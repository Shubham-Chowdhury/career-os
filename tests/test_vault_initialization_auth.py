"""Adversarial regression tests (Groups A-F) for trusted vault initialization (`017-C3`)."""

from __future__ import annotations

import base64
import json
import re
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
    RemoteVaultTargetPolicy,
    build_canonical_initial_bundle,
    prepare_vault_initialization_readonly,
    validate_vault_initialization_plan,
    verify_vault_initialization_authorization,
)
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.initialization import (
    VaultInitHmacAuthority,
    VaultInitializationExecutionResult,
    VaultInitSigningKeyPolicy,
    execute_authorized_vault_initialization,
)
from careeros.vault.models import ALLOWED_VAULT_WRITE_PATHS, VAULT_PATH_MANIFEST

_T0 = datetime(2026, 12, 26, 18, 0, tzinfo=UTC)
_APP_SHA = "9a02acf2724cdadae5f40a90e39a782abc15b426"
_BASE_SHA = "1" * 40
_BASE_TREE_SHA = "2" * 40
_NEW_TREE_SHA = "3" * 40
_NEW_COMMIT_SHA = "4" * 40
_CONCURRENT_SHA = "5" * 40
_UNREL_SHA = "a" * 40
_SECRET_CANARY = "ghs_canary_c3_secret_token_do_not_expose_123456"
_HMAC_KEY_CANARY = b"synthetic-vault-init-hmac-key-32b!"
_PRIVATE_FILE_CANARY = "PRIVATE_OWNER_CONTENT_CANARY_C3"


def _unrel_entries() -> list[dict[str, str]]:
    return [
        {"path": "README.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA},
        {"path": "OWNER_INPUTS.md", "type": "blob", "mode": "100755", "sha": _UNREL_SHA},
    ]


class _ExactCasC3Transport:
    """Self-contained deterministic GraphQL/REST transport for 017-C3 tests."""

    def __init__(
        self,
        *,
        owner: str = "example-synth",
        repo: str = "synth-vault",
        node_id: str = "R_vault_c3_001",
        private: bool = True,
        visibility: str = "private",
        head_sha: str = _BASE_SHA,
        graphql_mode: str = "ok",
        readback_fail: bool = False,
        contradictory_readback: bool = False,
        alter_unrelated_on_write: bool = False,
    ) -> None:
        self._owner = owner
        self._repo = repo
        self._node_id = node_id
        self._private = private
        self._visibility = visibility
        self.head_sha = head_sha
        self._graphql_mode = graphql_mode
        self._readback_fail = readback_fail
        self._contradictory_readback = contradictory_readback
        self._alter_unrelated_on_write = alter_unrelated_on_write
        self._commits: dict[str, str] = {head_sha: _BASE_TREE_SHA}
        self._trees: dict[str, list[dict[str, str]]] = {_BASE_TREE_SHA: _unrel_entries()}
        self._blobs: dict[str, dict[str, str]] = {head_sha: {}}
        self.write_methods: list[str] = []
        self.graphql_calls = 0
        self.rest_patch_calls = 0
        self._ambiguous_fired = False

    def seed_initialized(
        self,
        *,
        now: datetime = _T0,
        run_id: str = "run_c3_init_001",
        corrupt_manifest: bool = False,
    ) -> None:
        bundle = build_canonical_initial_bundle(now=now, run_id=run_id)
        files = dict(bundle.all_files())
        entries = list(_unrel_entries())
        entries.append({"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA})
        for p in sorted(files):
            entries.append({"path": p, "type": "blob", "mode": "100644", "sha": _UNREL_SHA})
        self._trees[_BASE_TREE_SHA] = entries
        if corrupt_manifest:
            files[VAULT_PATH_MANIFEST] = "{corrupt-json"
        self._blobs[self.head_sha] = files

    def seed_partial(self) -> None:
        entries = list(_unrel_entries())
        entries.append({"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA})
        entries.append(
            {"path": VAULT_PATH_MANIFEST, "type": "blob", "mode": "100644", "sha": _UNREL_SHA}
        )
        self._trees[_BASE_TREE_SHA] = entries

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
            if self._ambiguous_fired and self._readback_fail:
                raise GitHubCollectorError("Authoritative readback failed.")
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
            entries = [] if self._alter_unrelated_on_write else list(_unrel_entries())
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
                other = build_canonical_initial_bundle(
                    now=_T0 + timedelta(seconds=5),
                    run_id="run_contradictory",
                )
                blobs = dict(other.all_files())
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
            if self._graphql_mode == "conflict":
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps({"errors": [{"message": "beforeOid mismatch"}]}).encode(
                        "utf-8"
                    ),
                )
            if self._graphql_mode == "ambiguous_unlanded":
                self._ambiguous_fired = True
                raise GitHubCollectorError("Timeout before ref update.")
            if self._graphql_mode == "ambiguous_landed":
                self._ambiguous_fired = True
                self.head_sha = _NEW_COMMIT_SHA
                raise GitHubCollectorError("Lost response after ref update.")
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


def _policy(
    *,
    for_production: bool = False,
    require_exact_cas: bool = True,
    require_private: bool = True,
    allow_simulated_rest_mutation: bool = False,
) -> RemoteVaultTargetPolicy:
    return RemoteVaultTargetPolicy(
        expected_owner="example-synth",
        expected_repo="synth-vault",
        expected_branch="main",
        expected_repo_node_id="R_vault_c3_001",
        require_private=require_private,
        require_exact_cas=require_exact_cas,
        allow_simulated_rest_mutation=allow_simulated_rest_mutation,
        for_production=for_production,
    )


def _authority(
    *,
    revoked: bool = False,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    issuers: frozenset[str] | None = None,
) -> VaultInitHmacAuthority:
    return VaultInitHmacAuthority(
        {"key_init_1": _HMAC_KEY_CANARY},
        key_policies={
            "key_init_1": VaultInitSigningKeyPolicy(
                key_id="key_init_1",
                authorized_issuers=issuers or frozenset({"owner-ci-authority"}),
                authorized_purposes=frozenset({"runtime_vault_initialization"}),
                revoked=revoked,
                not_before=not_before,
                not_after=not_after,
            )
        },
    )


# ---------------------------------------------------------------------------
# Group A — Production lockout
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("exact_cas", [True, False])
def test_group_a_production_lockout_blocks_init_and_commit_with_zero_writes(
    exact_cas: bool,
) -> None:
    """Group A: for_production=True blocks initialize_empty_vault and commit_bundle."""
    transport = _ExactCasC3Transport()
    client = RateLimitedGitHubClient(transport=transport, credential=_cred())
    storage = GitHubVaultStorage(
        client=client,
        owner="example-synth",
        repo="synth-vault",
        branch="main",
        exact_cas=exact_cas,
        expected_repo_node_id="R_vault_c3_001",
        for_production=True,
    )
    bundle = build_canonical_initial_bundle(now=_T0, run_id="run_prod_lock_001")
    with pytest.raises(ReleaseError) as exc_init:
        storage.initialize_empty_vault(bundle, expected_base_commit_sha=_BASE_SHA)
    assert exc_init.value.code == "PRODUCTION_VAULT_MUTATION_DISABLED"
    assert transport.write_methods == []

    with pytest.raises(ReleaseError) as exc_commit:
        storage.commit_bundle(bundle, expected_revision=_BASE_SHA)
    assert exc_commit.value.code == "PRODUCTION_VAULT_MUTATION_DISABLED"
    assert transport.write_methods == []


def test_group_a_readonly_operations_remain_allowed_with_production_policy() -> None:
    """Group A: read-only prepare and load_bundle still work when for_production=True."""
    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_ro_allowed",
    )
    assert plan.read_only_prepared is True
    assert transport.write_methods == []

    transport.seed_initialized()
    client = RateLimitedGitHubClient(transport=transport, credential=_cred())
    storage = GitHubVaultStorage(
        client=client,
        owner="example-synth",
        repo="synth-vault",
        exact_cas=True,
        expected_repo_node_id="R_vault_c3_001",
        for_production=True,
    )
    loaded, _ = storage.load_bundle()
    assert loaded.manifest.revision == 0


# ---------------------------------------------------------------------------
# Group B — Canonical plan integrity
# ---------------------------------------------------------------------------


def test_group_b_canonical_plan_integrity_and_tamper_rejection() -> None:
    """Group B: valid plan reconstructs deterministically; tampered model_copy fails."""
    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_plan_001",
    )
    reconstructed = validate_vault_initialization_plan(
        plan,
        policy=_policy(for_production=False),
        expected_careeros_app_sha=_APP_SHA,
        expected_head_sha=_BASE_SHA,
    )
    assert frozenset(reconstructed.all_files()) == ALLOWED_VAULT_WRITE_PATHS

    for bad_update, expected_code in (
        ({"expected_owner": "wrong"}, "VAULT_INIT_POLICY_MISMATCH"),
        ({"expected_branch": "dev"}, "VAULT_INIT_TARGET_MISMATCH"),
        ({"expected_qualified_ref": "refs/heads/other"}, "VAULT_INIT_TARGET_MISMATCH"),
        ({"expected_head_sha": "not-an-oid"}, "INVALID_VAULT_INIT_PLAN_OID"),
        ({"careeros_app_sha": "not-an-oid"}, "INVALID_VAULT_INIT_PLAN_OID"),
        ({"initialization_now": _T0 + timedelta(seconds=1)}, "VAULT_INIT_BUNDLE_MISMATCH"),
        ({"initialization_run_id": "run_other_002"}, "VAULT_INIT_BUNDLE_MISMATCH"),
        ({"canonical_file_paths": ("state/vault_manifest.json",)}, "VAULT_INIT_BUNDLE_MISMATCH"),
        ({"canonical_bundle_digest": f"sha256:{'0' * 64}"}, "VAULT_INIT_BUNDLE_MISMATCH"),
        ({"plan_digest": f"sha256:{'0' * 64}"}, "VAULT_INIT_PLAN_DIGEST_MISMATCH"),
    ):
        tampered = plan.model_copy(update=bad_update)
        with pytest.raises(ReleaseError) as exc:
            validate_vault_initialization_plan(
                tampered,
                policy=_policy(for_production=False),
                expected_careeros_app_sha=_APP_SHA,
                expected_head_sha=_BASE_SHA,
            )
        assert exc.value.code == expected_code


# ---------------------------------------------------------------------------
# Group C — Cryptographic authorization
# ---------------------------------------------------------------------------


def test_group_c_cryptographic_authorization_and_rejections() -> None:
    """Group C: signed auth passes synthetic check; forged/revoked/expired/future fail."""
    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_crypto_001",
    )
    auth_issuer = _authority()
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_c3_001",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )

    verify_vault_initialization_authorization(
        plan=plan,
        authorization=auth,
        verifier=auth_issuer,
        policy=_policy(for_production=False),
        verified_now=_T0 + timedelta(minutes=1),
        expected_careeros_app_sha=_APP_SHA,
    )

    # Forged signature, wrong issuer, unknown key, revoked key, expired key window
    for bad_auth, verifier_inst in (
        (auth.model_copy(update={"signature": "0" * 64}), auth_issuer),
        (auth.model_copy(update={"issuer_id": "rogue-issuer"}), auth_issuer),
        (auth.model_copy(update={"key_id": "unknown-key"}), auth_issuer),
        (auth.model_copy(update={"evidence_classification": "production"}), auth_issuer),
        (auth, _authority(revoked=True)),
        (auth, _authority(not_after=_T0)),
    ):
        with pytest.raises(ReleaseError) as exc:
            verify_vault_initialization_authorization(
                plan=plan,
                authorization=bad_auth,
                verifier=verifier_inst,
                policy=_policy(for_production=False),
                verified_now=_T0 + timedelta(minutes=1),
                expected_careeros_app_sha=_APP_SHA,
            )
        assert exc.value.code == "UNVERIFIED_VAULT_INIT_RECEIPT"

    # Future-issued authorization rejected
    future_auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_future",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0 + timedelta(minutes=10),
        expires_at=_T0 + timedelta(minutes=25),
    )
    with pytest.raises(ReleaseError) as exc_future:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=future_auth,
            verifier=auth_issuer,
            policy=_policy(for_production=False),
            verified_now=_T0,
            expected_careeros_app_sha=_APP_SHA,
        )
    assert exc_future.value.code == "FUTURE_VAULT_INIT_AUTHORIZATION"

    # Excessive lifetime rejected on issuance
    with pytest.raises(ReleaseError) as exc_life:
        auth_issuer.issue_authorization(
            plan=plan,
            authorization_id="auth_long",
            issuer_id="owner-ci-authority",
            key_id="key_init_1",
            issued_at=_T0,
            expires_at=_T0 + timedelta(hours=5),
        )
    assert exc_life.value.code == "EXCESSIVE_VAULT_INIT_LIFETIME"


# ---------------------------------------------------------------------------
# Group D — Controlled execution
# ---------------------------------------------------------------------------


def test_group_d_controlled_execution_and_pre_write_guards() -> None:
    """Group D: controlled synthetic initialization succeeds with full readback; guards block."""
    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_exec_001",
    )
    auth_issuer = _authority()
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_exec_001",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )

    # Production lockout blocks immediately with zero writes
    with pytest.raises(ReleaseError) as exc_prod:
        execute_authorized_vault_initialization(
            transport=transport,
            credential=_cred(),
            policy=_policy(for_production=True),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )
    assert exc_prod.value.code == "PRODUCTION_VAULT_BOOTSTRAP_DISABLED"
    assert transport.write_methods == []

    # Invalid authorization blocks before any mutation
    with pytest.raises(ReleaseError):
        execute_authorized_vault_initialization(
            transport=transport,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth.model_copy(update={"signature": "0" * 64}),
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )
    assert transport.write_methods == []

    # No REST downgrade allowed
    with pytest.raises(ReleaseError) as exc_cas:
        execute_authorized_vault_initialization(
            transport=transport,
            credential=_cred(),
            policy=_policy(for_production=False, require_exact_cas=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )
    assert exc_cas.value.code == "VAULT_INIT_POLICY_CAS_REQUIRED"
    assert transport.write_methods == []

    # Pre-write expiry check blocks before mutation
    calls = 0

    def _clock_expires_before_write() -> datetime:
        nonlocal calls
        calls += 1
        return _T0 + timedelta(minutes=1) if calls == 1 else _T0 + timedelta(minutes=20)

    with pytest.raises(ReleaseError) as exc_exp:
        execute_authorized_vault_initialization(
            transport=transport,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=_clock_expires_before_write,
        )
    assert exc_exp.value.code == "EXPIRED_VAULT_INIT_AUTHORIZATION"
    assert transport.write_methods == []

    # Successful controlled synthetic initialization
    res = execute_authorized_vault_initialization(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=False),
        plan=plan,
        authorization=auth,
        verifier=auth_issuer,
        expected_careeros_app_sha=_APP_SHA,
        now_fn=lambda: _T0 + timedelta(minutes=1),
    )
    assert isinstance(res, VaultInitializationExecutionResult)
    assert res.status == "initialized"
    assert res.revision == 0
    assert res.revision_id == _NEW_COMMIT_SHA
    assert res.mutated is True
    assert res.readback_verified is True
    assert res.unrelated_files_count == 2
    assert res.production_publishing_enabled is False
    assert res.production_scheduling_enabled is False
    assert transport.graphql_calls == 1
    assert transport.rest_patch_calls == 0

    # Replay of identical authorization causes no second write and returns replayed_verified
    writes_before_replay = len(transport.write_methods)
    replay = execute_authorized_vault_initialization(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=False),
        plan=plan,
        authorization=auth,
        verifier=auth_issuer,
        expected_careeros_app_sha=_APP_SHA,
        now_fn=lambda: _T0 + timedelta(minutes=2),
    )
    assert replay.status == "replayed_verified"
    assert replay.mutated is False
    assert len(transport.write_methods) == writes_before_replay


# ---------------------------------------------------------------------------
# Group E — Recovery and replay
# ---------------------------------------------------------------------------


def test_group_e_recovery_replay_conflicts_and_post_write_verification() -> None:
    """Group E: concurrent HEAD, partial/corrupt/unexpected state, contradictory/altered fail."""
    auth_issuer = _authority()

    # Concurrent HEAD change after preparation
    t_head = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=t_head,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_e_001",
    )
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_e_001",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )
    t_head.head_sha = _CONCURRENT_SHA
    with pytest.raises(StaleRevisionError, match="HEAD changed"):
        execute_authorized_vault_initialization(
            transport=t_head,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )
    assert t_head.write_methods == []

    # Partial, corrupt, and unexpected managed state fail closed
    t_part = _ExactCasC3Transport()
    t_part.seed_partial()
    with pytest.raises(StorageError, match="Partially initialized"):
        execute_authorized_vault_initialization(
            transport=t_part,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )

    t_unexp = _ExactCasC3Transport()
    t_unexp.seed_unexpected_managed()
    with pytest.raises(StorageError, match="Unexpected managed file"):
        execute_authorized_vault_initialization(
            transport=t_unexp,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )

    t_corrupt = _ExactCasC3Transport()
    t_corrupt.seed_initialized(corrupt_manifest=True)
    with pytest.raises(KnowledgeValidationError, match="Corrupt JSON"):
        execute_authorized_vault_initialization(
            transport=t_corrupt,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )

    # Different bundle already initialized refuses uncertain replay
    t_diff = _ExactCasC3Transport(head_sha=_CONCURRENT_SHA)
    t_diff.seed_initialized(now=_T0 + timedelta(seconds=10), run_id="run_other_init")
    with pytest.raises(StorageError, match="replay is uncertain"):
        execute_authorized_vault_initialization(
            transport=t_diff,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )

    # Contradictory readback and altered unrelated files fail closed
    t_contra = _ExactCasC3Transport(contradictory_readback=True)
    with pytest.raises(StorageError, match="contradicts"):
        execute_authorized_vault_initialization(
            transport=t_contra,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )

    t_unrel = _ExactCasC3Transport(alter_unrelated_on_write=True)
    with pytest.raises(StorageError, match="unrelated repository entries altered"):
        execute_authorized_vault_initialization(
            transport=t_unrel,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )


# ---------------------------------------------------------------------------
# Group F — Privacy and workflow isolation
# ---------------------------------------------------------------------------


def test_group_f_privacy_redaction_and_workflow_isolation() -> None:
    """Group F: secrets redacted, no private contents leaked, template pins match CI."""
    auth_issuer = _authority()
    assert _HMAC_KEY_CANARY.decode("utf-8") not in repr(auth_issuer)
    assert "redacted" in repr(auth_issuer)

    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_f_001",
    )
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_f_001",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )
    res = execute_authorized_vault_initialization(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=False),
        plan=plan,
        authorization=auth,
        verifier=auth_issuer,
        expected_careeros_app_sha=_APP_SHA,
        now_fn=lambda: _T0 + timedelta(minutes=1),
    )
    serialized = res.model_dump_json()
    for canary in (
        _SECRET_CANARY,
        _HMAC_KEY_CANARY.decode("utf-8"),
        _PRIVATE_FILE_CANARY,
        "example-synth",
        "synth-vault",
        "R_vault_c3_001",
    ):
        assert canary not in serialized
        assert canary not in repr(res)

    repo_root = Path(__file__).resolve().parents[1]
    ci_yml = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    setup_pin = re.findall(r"actions/setup-python@[0-9a-f]{40}", ci_yml)[0]
    checkout_pin = re.findall(r"actions/checkout@[0-9a-f]{40}", ci_yml)[0]
    init_tpl = (repo_root / "docs" / "templates" / "career-vault-initialize.yml").read_text(
        encoding="utf-8"
    )
    assert setup_pin in init_tpl
    assert checkout_pin in init_tpl
    assert "contents: read" in init_tpl
    assert "contents: write" not in init_tpl
    assert 'VAULT_INIT_ACTIVATION_ENABLED: "false"' in init_tpl
    assert 'PRODUCTION_PUBLISHING_ENABLED: "false"' in init_tpl
    assert 'PRODUCTION_SCHEDULING_ENABLED: "false"' in init_tpl

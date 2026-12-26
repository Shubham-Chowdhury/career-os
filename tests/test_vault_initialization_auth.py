"""Adversarial regression tests (Groups A-F) for trusted vault initialization (`017-C3`)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from careeros.collectors.models import GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.collectors.transport import RateLimitedGitHubClient, UrllibGitHubTransport
from careeros.errors import (
    GitHubCollectorError,
    KnowledgeValidationError,
    ReleaseError,
    StaleRevisionError,
    StorageError,
)
from careeros.vault.bootstrap import (
    MAX_VAULT_INIT_CLOCK_SKEW_SECONDS,
    MAX_VAULT_INIT_LIFETIME_SECONDS,
    PreActivationQualificationReport,
    RemoteVaultTargetPolicy,
    VaultBootstrapReport,
    build_canonical_initial_bundle,
    prepare_vault_initialization_readonly,
    qualify_pre_activation_readonly,
    validate_vault_initialization_plan,
    verify_vault_initialization_authorization,
)
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.initialization import (
    SyntheticVaultTransport,
    VaultInitHmacAuthority,
    VaultInitializationExecutionContext,
    VaultInitializationExecutionResult,
    VaultInitSigningKeyPolicy,
    evaluate_vault_initialization_context,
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


class _ExactCasC3Transport(SyntheticVaultTransport):
    """Self-contained deterministic GraphQL/REST transport for 017-C3/C4 tests."""

    def __init__(
        self,
        *,
        owner: str = "example-synth",
        repo: str = "synth-vault",
        node_id: str = "R_vault_c3_001",
        private: bool = True,
        visibility: str = "private",
        head_sha: str = _BASE_SHA,
        truncated: bool = False,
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
        self._truncated = truncated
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

    # Replay without durable operation provenance fails closed with zero additional writes
    writes_before_replay = len(transport.write_methods)
    with pytest.raises(StorageError, match="durable replay provenance is unavailable"):
        execute_authorized_vault_initialization(
            transport=transport,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=2),
        )
    assert len(transport.write_methods) == writes_before_replay


def test_group_c2_authority_constructor_bounds() -> None:
    """Group C2: VaultInitHmacAuthority rejects out-of-bounds lifetime/skew and accepts limits."""
    policies = {
        "key_init_1": VaultInitSigningKeyPolicy(
            key_id="key_init_1",
            authorized_issuers=frozenset({"owner-ci-authority"}),
            authorized_purposes=frozenset({"runtime_vault_initialization"}),
        )
    }
    for bad_life in (0, MAX_VAULT_INIT_LIFETIME_SECONDS + 1):
        with pytest.raises(ValueError, match="max_lifetime_seconds"):
            VaultInitHmacAuthority(
                {"key_init_1": _HMAC_KEY_CANARY},
                key_policies=policies,
                max_lifetime_seconds=bad_life,
            )
    for bad_skew in (-1, MAX_VAULT_INIT_CLOCK_SKEW_SECONDS + 1):
        with pytest.raises(ValueError, match="max_clock_skew_seconds"):
            VaultInitHmacAuthority(
                {"key_init_1": _HMAC_KEY_CANARY},
                key_policies=policies,
                max_clock_skew_seconds=bad_skew,
            )
    auth_min = VaultInitHmacAuthority(
        {"key_init_1": _HMAC_KEY_CANARY},
        key_policies=policies,
        max_lifetime_seconds=1,
        max_clock_skew_seconds=0,
    )
    auth_max = VaultInitHmacAuthority(
        {"key_init_1": _HMAC_KEY_CANARY},
        key_policies=policies,
        max_lifetime_seconds=MAX_VAULT_INIT_LIFETIME_SECONDS,
        max_clock_skew_seconds=MAX_VAULT_INIT_CLOCK_SKEW_SECONDS,
    )
    assert "redacted" in repr(auth_min) and "redacted" in repr(auth_max)


def test_group_c3_signing_key_policy_rejections() -> None:
    """Group C3: missing/malformed/mismatched/purpose/window/not-yet-valid policies fail."""
    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_c3_policy",
    )
    valid_policy = VaultInitSigningKeyPolicy(
        key_id="key_init_1",
        authorized_issuers=frozenset({"owner-ci-authority"}),
        authorized_purposes=frozenset({"runtime_vault_initialization"}),
    )

    no_policy_auth = VaultInitHmacAuthority({"key_init_1": _HMAC_KEY_CANARY}, key_policies={})
    with pytest.raises(ReleaseError) as exc_unauth:
        no_policy_auth.issue_authorization(
            plan=plan,
            authorization_id="auth_p1",
            issuer_id="owner-ci-authority",
            key_id="key_init_1",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )
    assert exc_unauth.value.code == "VAULT_INIT_KEY_UNAUTHORIZED"

    malformed_policy_auth = VaultInitHmacAuthority(
        {"key_init_1": _HMAC_KEY_CANARY},
        key_policies={"key_init_1": valid_policy.model_copy(update={"key_id": ""})},
    )
    with pytest.raises(ReleaseError) as exc_invalid:
        malformed_policy_auth.issue_authorization(
            plan=plan,
            authorization_id="auth_p2",
            issuer_id="owner-ci-authority",
            key_id="key_init_1",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )
    assert exc_invalid.value.code == "VAULT_INIT_KEY_POLICY_INVALID"

    mismatch_auth = VaultInitHmacAuthority(
        {"key_init_1": _HMAC_KEY_CANARY},
        key_policies={"key_init_1": valid_policy.model_copy(update={"key_id": "other_key"})},
    )
    with pytest.raises(ReleaseError) as exc_mismatch:
        mismatch_auth.issue_authorization(
            plan=plan,
            authorization_id="auth_p3",
            issuer_id="owner-ci-authority",
            key_id="key_init_1",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )
    assert exc_mismatch.value.code == "VAULT_INIT_KEY_POLICY_MISMATCH"

    purpose_auth = VaultInitHmacAuthority(
        {"key_init_1": _HMAC_KEY_CANARY},
        key_policies={
            "key_init_1": valid_policy.model_copy(update={"authorized_purposes": frozenset()})
        },
    )
    with pytest.raises(ReleaseError) as exc_purpose:
        purpose_auth.issue_authorization(
            plan=plan,
            authorization_id="auth_p4",
            issuer_id="owner-ci-authority",
            key_id="key_init_1",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )
    assert exc_purpose.value.code == "VAULT_INIT_PURPOSE_UNAUTHORIZED"

    window_auth = VaultInitHmacAuthority(
        {"key_init_1": _HMAC_KEY_CANARY},
        key_policies={
            "key_init_1": VaultInitSigningKeyPolicy(
                key_id="key_init_1",
                authorized_issuers=frozenset({"owner-ci-authority"}),
                authorized_purposes=frozenset({"runtime_vault_initialization"}),
                not_before=_T0 + timedelta(minutes=10),
                not_after=_T0,
            )
        },
    )
    with pytest.raises(ReleaseError) as exc_window:
        window_auth.issue_authorization(
            plan=plan,
            authorization_id="auth_p5",
            issuer_id="owner-ci-authority",
            key_id="key_init_1",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )
    assert exc_window.value.code == "VAULT_INIT_KEY_WINDOW_INVALID"

    not_yet_auth = VaultInitHmacAuthority(
        {"key_init_1": _HMAC_KEY_CANARY},
        key_policies={
            "key_init_1": VaultInitSigningKeyPolicy(
                key_id="key_init_1",
                authorized_issuers=frozenset({"owner-ci-authority"}),
                authorized_purposes=frozenset({"runtime_vault_initialization"}),
                not_before=_T0 + timedelta(minutes=5),
                not_after=_T0 + timedelta(minutes=30),
            )
        },
    )
    with pytest.raises(ReleaseError) as exc_nyv:
        not_yet_auth.issue_authorization(
            plan=plan,
            authorization_id="auth_p6",
            issuer_id="owner-ci-authority",
            key_id="key_init_1",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )
    assert exc_nyv.value.code == "VAULT_INIT_KEY_NOT_YET_VALID"


def test_group_c4_authorization_issuance_timestamps() -> None:
    """Group C4: naive timestamps and expires_at <= issued_at fail issuance."""
    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_c4_ts",
    )
    auth_issuer = _authority()
    naive = datetime(2026, 12, 26, 18, 0)
    for bad_issued, bad_expires in ((naive, _T0 + timedelta(minutes=5)), (_T0, naive)):
        with pytest.raises(ReleaseError) as exc_ts:
            auth_issuer.issue_authorization(
                plan=plan,
                authorization_id="auth_ts",
                issuer_id="owner-ci-authority",
                key_id="key_init_1",
                issued_at=bad_issued,
                expires_at=bad_expires,
            )
        assert exc_ts.value.code == "INVALID_VAULT_INIT_TIMESTAMPS"

    for bad_exp in (_T0, _T0 - timedelta(minutes=1)):
        with pytest.raises(ReleaseError) as exc_exp:
            auth_issuer.issue_authorization(
                plan=plan,
                authorization_id="auth_exp",
                issuer_id="owner-ci-authority",
                key_id="key_init_1",
                issued_at=_T0,
                expires_at=bad_exp,
            )
        assert exc_exp.value.code == "EXPIRED_VAULT_INIT_AUTHORIZATION"


def test_group_c5_verify_authorization_direct_false_paths() -> None:
    """Group C5: blank issuer/key, wrong plan_digest, bad sig len, or bad purpose -> False."""
    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_c5_direct",
    )
    auth_issuer = _authority()
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_c5",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=10),
    )
    assert auth_issuer.verify_initialization_authorization(auth, plan=plan, now=_T0) is True
    for update in (
        {"issuer_id": "   "},
        {"key_id": "   "},
        {"plan_digest": f"sha256:{'0' * 64}"},
        {"signature": "abcd"},
        {"operation_purpose": "release_approval"},
    ):
        assert (
            auth_issuer.verify_initialization_authorization(
                auth.model_copy(update=update),
                plan=plan,
                now=_T0,
            )
            is False
        )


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
    with pytest.raises(StorageError, match="durable replay provenance is unavailable"):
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
    assert t_diff.write_methods == []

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


def test_group_e2_post_write_invalid_or_non_advancing_revision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group E2: post-write invalid or non-advancing revision SHA fails closed."""
    import careeros.vault.initialization as init_mod

    transport = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_e2_sha",
    )
    auth_issuer = _authority()
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_e2_sha",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )

    for bad_rev_id in ("not-a-git-oid", _BASE_SHA):

        def _bad_guarded(rev_id: str = bad_rev_id, **kwargs: object) -> VaultBootstrapReport:
            del kwargs
            return VaultBootstrapReport(
                status="initialized",
                revision=0,
                revision_id=rev_id,
                manifest_digest=plan.canonical_manifest_digest,
                file_paths=plan.canonical_file_paths,
                mutated=True,
            )

        monkeypatch.setattr(init_mod, "bootstrap_remote_vault_guarded", _bad_guarded)
        with pytest.raises(StorageError, match="invalid or non-advancing SHA"):
            execute_authorized_vault_initialization(
                transport=transport,
                credential=_cred(),
                policy=_policy(for_production=False),
                plan=plan,
                authorization=auth,
                verifier=auth_issuer,
                expected_careeros_app_sha=_APP_SHA,
                now_fn=lambda: _T0 + timedelta(minutes=1),
            )


def test_group_e3_post_write_verification_contradicts_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Group E3: post-write HEAD mismatch after guarded write fails closed."""
    import careeros.vault.initialization as init_mod

    t_fresh = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=t_fresh,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_e3_contra",
    )
    auth_issuer = _authority()
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_e3_contra",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )

    bundle = build_canonical_initial_bundle(now=_T0, run_id="run_e3_contra")
    t_fresh._trees[_NEW_TREE_SHA] = _unrel_entries() + [
        {"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA},
        *[
            {"path": p, "type": "blob", "mode": "100644", "sha": _UNREL_SHA}
            for p in sorted(bundle.all_files())
        ],
    ]
    t_fresh._commits[_NEW_COMMIT_SHA] = _NEW_TREE_SHA
    t_fresh._blobs[_NEW_COMMIT_SHA] = dict(bundle.all_files())

    def _fake_guarded(**kwargs: object) -> VaultBootstrapReport:
        del kwargs
        t_fresh.head_sha = _NEW_COMMIT_SHA
        return VaultBootstrapReport(
            status="initialized",
            revision=0,
            revision_id=_CONCURRENT_SHA,
            manifest_digest=plan.canonical_manifest_digest,
            file_paths=plan.canonical_file_paths,
            mutated=True,
        )

    monkeypatch.setattr(init_mod, "bootstrap_remote_vault_guarded", _fake_guarded)
    with pytest.raises(StorageError, match="Independent post-write vault verification failed"):
        execute_authorized_vault_initialization(
            transport=t_fresh,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )


def test_group_e4_fail_closed_replay_without_durable_provenance() -> None:
    """Group E4: matching bundle or unrelated count without durable provenance fails closed."""
    t_base = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=t_base,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_e4_replay",
    )
    auth_issuer = _authority()
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_e4_replay",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )

    # Matching canonical bundle at new HEAD without durable provenance -> rejected, zero writes
    t_match = _ExactCasC3Transport(head_sha=_NEW_COMMIT_SHA)
    t_match.seed_initialized(now=_T0, run_id="run_e4_replay")
    with pytest.raises(StorageError, match="durable replay provenance is unavailable"):
        execute_authorized_vault_initialization(
            transport=t_match,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )
    assert t_match.write_methods == []

    # Same unrelated-file count (2) but different unrelated-file identities -> rejected, zero writes
    t_swapped = _ExactCasC3Transport(head_sha=_NEW_COMMIT_SHA)
    t_swapped.seed_initialized(now=_T0, run_id="run_e4_replay")
    t_swapped._trees[_BASE_TREE_SHA][1]["path"] = "OTHER_FILE.md"
    with pytest.raises(StorageError, match="durable replay provenance is unavailable"):
        execute_authorized_vault_initialization(
            transport=t_swapped,
            credential=_cred(),
            policy=_policy(for_production=False),
            plan=plan,
            authorization=auth,
            verifier=auth_issuer,
            expected_careeros_app_sha=_APP_SHA,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )
    assert t_swapped.write_methods == []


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


# ---------------------------------------------------------------------------
# 017-C4 — Transport isolation, confirmation binding, context & qualification
# ---------------------------------------------------------------------------


def test_group_a_c4_transport_isolation_blocks_network_and_wrappers() -> None:
    """Group A (017-C4): UrllibGitHubTransport, forwarding wrappers, and fake labels fail."""
    t_plan = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=t_plan,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_c4_a1",
    )
    auth_issuer = _authority()
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_c4_a1",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )

    class _ForwardingProxy:
        is_synthetic = True
        transport_kind = "synthetic"

        def __init__(self, inner: object) -> None:
            self._inner = inner

        def request(
            self,
            method: str,
            url: str,
            *,
            headers: Mapping[str, str],
            timeout_seconds: float,
            max_response_bytes: int,
        ) -> CollectorHttpResponse:
            del method, url, headers, timeout_seconds, max_response_bytes
            raise AssertionError("Proxy must never be invoked.")

    class _SneakySyntheticSubclass(SyntheticVaultTransport):
        def __init__(self, inner: object) -> None:
            self._inner = inner

    urllib_transport = UrllibGitHubTransport()
    for bad_transport in (
        urllib_transport,
        _ForwardingProxy(urllib_transport),
        _SneakySyntheticSubclass(urllib_transport),
        _SneakySyntheticSubclass(_ForwardingProxy(object())),
    ):
        with pytest.raises(ReleaseError) as exc:
            execute_authorized_vault_initialization(
                transport=bad_transport,
                credential=_cred(),
                policy=_policy(for_production=False),
                plan=plan,
                authorization=auth,
                verifier=auth_issuer,
                expected_careeros_app_sha=_APP_SHA,
                now_fn=lambda: _T0 + timedelta(minutes=1),
            )
        assert exc.value.code == "UNTRUSTED_SYNTHETIC_TRANSPORT"


def test_group_b_c4_authorization_confirmation_and_v2_domain_binding() -> None:
    """Group B (017-C4): confirmation tampering, missing plan_digest, and v1 sigs fail."""
    t_plan = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=t_plan,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_c4_b1",
    )
    auth_issuer = _authority()
    auth = auth_issuer.issue_authorization(
        plan=plan,
        authorization_id="auth_c4_b1",
        issuer_id="owner-ci-authority",
        key_id="key_init_1",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
    )

    with pytest.raises(ReleaseError) as exc_blank_conf:
        auth_issuer.issue_authorization(
            plan=plan,
            authorization_id="auth_c4_b2",
            issuer_id="owner-ci-authority",
            key_id="key_init_1",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=15),
            confirmation_token="WRONG_CONFIRM",
        )
    assert exc_blank_conf.value.code == "INVALID_VAULT_INIT_CONFIRMATION"

    for bad_conf in ("", "CONFIRM_READONLY_BOOTSTRAP_QUALIFICATION"):
        with pytest.raises(ReleaseError) as exc_conf:
            verify_vault_initialization_authorization(
                plan=plan,
                authorization=auth.model_copy(update={"confirmation_token": bad_conf}),
                verifier=auth_issuer,
                policy=_policy(for_production=False),
                verified_now=_T0 + timedelta(minutes=1),
                expected_careeros_app_sha=_APP_SHA,
            )
        assert exc_conf.value.code == "INVALID_VAULT_INIT_CONFIRMATION"

    with pytest.raises(ReleaseError) as exc_no_pd:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=auth.model_copy(update={"plan_digest": None}),
            verifier=auth_issuer,
            policy=_policy(for_production=False),
            verified_now=_T0 + timedelta(minutes=1),
            expected_careeros_app_sha=_APP_SHA,
        )
    assert exc_no_pd.value.code == "VAULT_INIT_DIGEST_MISMATCH"

    # Legacy v1 signature without confirmation_token/v2 domain is rejected
    v1_payload = {
        "authorization_id": auth.authorization_id,
        "operation_purpose": auth.operation_purpose,
        "issuer_id": auth.issuer_id,
        "key_id": auth.key_id,
        "owner_scope": auth.owner_scope,
        "expected_owner": auth.expected_owner,
        "expected_repo": auth.expected_repo,
        "expected_repo_node_id": auth.expected_repo_node_id,
        "expected_branch": auth.expected_branch,
        "expected_head_sha": auth.expected_head_sha,
        "careeros_app_sha": auth.careeros_app_sha,
        "canonical_bundle_digest": auth.canonical_bundle_digest,
        "plan_digest": plan.plan_digest,
        "evidence_classification": auth.evidence_classification,
        "issued_at": auth.issued_at.astimezone(UTC).isoformat(),
        "expires_at": auth.expires_at.astimezone(UTC).isoformat(),
    }
    v1_sig = hmac.new(
        _HMAC_KEY_CANARY,
        b"careeros:vault:init_auth:v1\n"
        + json.dumps(v1_payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    with pytest.raises(ReleaseError) as exc_v1:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=auth.model_copy(update={"signature": v1_sig}),
            verifier=auth_issuer,
            policy=_policy(for_production=False),
            verified_now=_T0 + timedelta(minutes=1),
            expected_careeros_app_sha=_APP_SHA,
        )
    assert exc_v1.value.code == "UNVERIFIED_VAULT_INIT_RECEIPT"


def test_group_c_c4_execution_context_and_production_lockout() -> None:
    """Group C (017-C4): execution context enforces owner, trigger, cost, and prod lockout."""
    t_plan = _ExactCasC3Transport()
    plan = prepare_vault_initialization_readonly(
        transport=t_plan,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_c4_c1",
    )
    valid_ctx = VaultInitializationExecutionContext(
        trigger_type="workflow_dispatch",
        workflow_operation="runtime_vault_initialization",
        activation_requested=False,
        live_execution_requested=False,
        observed_owner="example-synth",
        observed_repo="synth-vault",
        observed_repo_node_id="R_vault_c3_001",
        observed_visibility="private",
        observed_branch="main",
        observed_head_sha=_BASE_SHA,
        verified_app_sha=_APP_SHA,
        owner_identity_verified=True,
        authorized_owner_login="example-synth",
        canonical_plan_digest=plan.plan_digest,
        authorization_expires_at=_T0 + timedelta(minutes=15),
        cost_readiness_verified=True,
        billing_recheck_completed=True,
    )
    evaluate_vault_initialization_context(
        context=valid_ctx,
        policy=_policy(for_production=False),
        plan=plan,
        verified_now=_T0 + timedelta(minutes=1),
    )

    for bad_update, expected_code in (
        ({"workflow_operation": "other_op"}, "INVALID_EXECUTION_CONTEXT"),
        ({"trigger_type": "schedule"}, "UNEXPECTED_TRIGGER_TYPE"),
        ({"owner_identity_verified": False}, "UNVERIFIED_OWNER_IDENTITY"),
        ({"authorized_owner_login": "other-owner"}, "UNVERIFIED_OWNER_IDENTITY"),
        ({"observed_visibility": "public"}, "EXECUTION_CONTEXT_MISMATCH"),
        ({"observed_repo_node_id": "R_wrong"}, "EXECUTION_CONTEXT_MISMATCH"),
        ({"verified_app_sha": "9" * 40}, "EXECUTION_CONTEXT_MISMATCH"),
        ({"canonical_plan_digest": f"sha256:{'0' * 64}"}, "EXECUTION_CONTEXT_PLAN_MISMATCH"),
        ({"authorization_expires_at": _T0}, "EXPIRED_VAULT_INIT_AUTHORIZATION"),
        ({"cost_readiness_verified": False}, "COST_READINESS_UNVERIFIED"),
        ({"billing_recheck_completed": False}, "COST_READINESS_UNVERIFIED"),
        (
            {"activation_requested": True, "live_execution_requested": True},
            "PRODUCTION_VAULT_BOOTSTRAP_DISABLED",
        ),
    ):
        with pytest.raises(ReleaseError) as exc:
            evaluate_vault_initialization_context(
                context=valid_ctx.model_copy(update=bad_update),
                policy=_policy(for_production=False),
                plan=plan,
                verified_now=_T0 + timedelta(minutes=1),
            )
        assert exc.value.code == expected_code

    with pytest.raises(ReleaseError) as exc_prod:
        evaluate_vault_initialization_context(
            context=valid_ctx.model_copy(update={"activation_requested": True}),
            policy=_policy(for_production=True),
            plan=plan,
            verified_now=_T0 + timedelta(minutes=1),
        )
    assert exc_prod.value.code == "PRODUCTION_VAULT_BOOTSTRAP_DISABLED"


def test_group_d_g_c4_pre_activation_qualification_and_cost_privacy() -> None:
    """Groups D & G (017-C4): read-only pre-activation qualification never writes or leaks."""
    t_ok = _ExactCasC3Transport()
    report = qualify_pre_activation_readonly(
        transport=t_ok,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_c4_qual_001",
        cost_readiness_status="historical_only_recheck_required",
    )
    assert isinstance(report, PreActivationQualificationReport)
    assert report.status == "qualified_uninitialized"
    assert report.cost_readiness_status == "historical_only_recheck_required"
    assert report.live_mutation_authorized is False
    assert report.credentials_provisioned is False
    assert report.owner_consent_verified is False
    assert report.provider_write_qualified is False
    assert report.mutated is False
    assert report.production_publishing_enabled is False
    assert report.production_scheduling_enabled is False
    assert t_ok.write_methods == []

    serialized = report.model_dump_json()
    for canary in (_SECRET_CANARY, "example-synth", "synth-vault", "R_vault_c3_001"):
        assert canary not in serialized
        assert canary not in repr(report)

    t_trunc = _ExactCasC3Transport(truncated=True)
    with pytest.raises(StorageError, match="truncated"):
        qualify_pre_activation_readonly(
            transport=t_trunc,
            credential=_cred(),
            policy=_policy(for_production=True),
            careeros_app_sha=_APP_SHA,
            now=_T0,
            run_id="run_c4_qual_trunc",
        )
    assert t_trunc.write_methods == []

    t_init = _ExactCasC3Transport()
    t_init.seed_initialized()
    with pytest.raises(StorageError, match="already initialized"):
        qualify_pre_activation_readonly(
            transport=t_init,
            credential=_cred(),
            policy=_policy(for_production=True),
            careeros_app_sha=_APP_SHA,
            now=_T0,
            run_id="run_c4_qual_init",
        )
    assert t_init.write_methods == []

    init_report = qualify_pre_activation_readonly(
        transport=t_init,
        credential=_cred(),
        policy=_policy(for_production=True),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_c4_qual_init2",
        require_uninitialized=False,
    )
    assert init_report.status == "already_initialized"
    assert init_report.live_mutation_authorized is False
    assert t_init.write_methods == []

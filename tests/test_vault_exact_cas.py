"""Regression tests (1-14) for GraphQL exact-CAS private vault storage (`Prompt 017-B`)."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

import pytest

from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.collectors.transport import RateLimitedGitHubClient
from careeros.errors import (
    GitHubCollectorError,
    GitHubResponseError,
    ReleaseError,
    StaleRevisionError,
    StorageError,
)
from careeros.knowledge.entities import PersonalProfile
from careeros.knowledge.enums import PrivacyClassification, ProvenanceSource
from careeros.vault.bootstrap import RemoteVaultTargetPolicy, bootstrap_remote_vault_guarded
from careeros.vault.cas import (
    GitHubExactCasMutationInput,
    execute_graphql_exact_cas_ref_update,
)
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.models import ALLOWED_VAULT_WRITE_PATHS, VaultStateBundle

_T0 = datetime(2026, 12, 26, 16, 0, tzinfo=UTC)
_BASE_SHA = "1" * 40
_C1_SHA = "2" * 40
_C2_SHA = "3" * 40
_OTHER_SHA = "4" * 40
_TREE0_SHA = "a" * 40
_TREE1_SHA = "b" * 40
_TREE2_SHA = "c" * 40
_UNREL_SHA = "d" * 40
_STATE_DIR_SHA = "e" * 40
_BLOB_SHA = "f" * 40
_SECRET_CANARY = "ghp_exact_cas_canary_do_not_leak_017b"


def _initial_tree() -> list[dict[str, str]]:
    return [
        {"path": "README.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA},
        {"path": "OWNER_INPUTS.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA},
        {"path": "certificates", "type": "tree", "mode": "040000", "sha": _UNREL_SHA},
        {
            "path": "certificates/raw/cert.pdf",
            "type": "blob",
            "mode": "100644",
            "sha": _UNREL_SHA,
        },
    ]


class _ExactCasGitHubTransport:
    """Deterministic GraphQL `updateRefs` + Git Data API mock transport."""

    def __init__(
        self,
        *,
        owner: str = "example-synth",
        repo: str = "synth-vault",
        node_id: str = "R_vault_cas_001",
        private: bool = True,
        visibility: str = "private",
        head_sha: str = _BASE_SHA,
        graphql_mode: str = "ok",
        graphql_error_msg: str = "beforeOid mismatch",
        fail_post_head_read: bool = False,
        post_head_override: str | None = None,
        corrupt_prepared_content: bool = False,
        drop_unrelated_in_commit: bool = False,
        truncated_tree: bool = False,
    ) -> None:
        self.owner = owner
        self.repo = repo
        self.node_id = node_id
        self.private = private
        self.visibility = visibility
        self.head_sha = head_sha
        self.graphql_mode = graphql_mode
        self.graphql_error_msg = graphql_error_msg
        self.fail_post_head_read = fail_post_head_read
        self.post_head_override = post_head_override
        self.corrupt_prepared_content = corrupt_prepared_content
        self.drop_unrelated_in_commit = drop_unrelated_in_commit
        self.truncated_tree = truncated_tree

        self.rest_patch_calls: int = 0
        self.graphql_calls: int = 0
        self.last_graphql_payload: dict[str, object] | None = None
        self._commit_counter: int = 0
        self._commit_trees: dict[str, str] = {_BASE_SHA: _TREE0_SHA}
        self._trees: dict[str, list[dict[str, str]]] = {_TREE0_SHA: _initial_tree()}
        self._files_by_commit: dict[str, dict[str, str]] = {}
        self._post_mutation_read_armed: bool = False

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
        if method == "GET" and url.endswith(f"/repos/{self.owner}/{self.repo}"):
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps(
                    {
                        "name": self.repo,
                        "owner": {"login": self.owner},
                        "node_id": self.node_id,
                        "private": self.private,
                        "visibility": self.visibility,
                    }
                ).encode("utf-8"),
            )
        if method == "GET" and "/git/ref/heads/" in url:
            if self._post_mutation_read_armed and self.fail_post_head_read:
                raise GitHubCollectorError("Readback network failure.")
            if self._post_mutation_read_armed and self.post_head_override is not None:
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps({"object": {"sha": self.post_head_override}}).encode("utf-8"),
                )
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"object": {"sha": self.head_sha}}).encode("utf-8"),
            )
        if method == "GET" and "/git/commits/" in url:
            sha = url.rsplit("/", 1)[-1]
            t_sha = self._commit_trees.get(sha, _TREE0_SHA)
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"tree": {"sha": t_sha}}).encode("utf-8"),
            )
        if method == "GET" and "/git/trees/" in url:
            t_sha = url.rsplit("/", 1)[-1].split("?", 1)[0]
            entries = self._trees.get(t_sha, _initial_tree())
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"tree": entries, "truncated": self.truncated_tree}).encode(
                    "utf-8"
                ),
            )
        if method == "GET" and "/contents/" in url:
            path = url.split("/contents/", 1)[1].split("?", 1)[0]
            ref_sha = url.split("ref=", 1)[1]
            content = self._files_by_commit.get(ref_sha, {}).get(path)
            if content is None:
                return CollectorHttpResponse(status_code=404, body=b"{}")
            if self.corrupt_prepared_content and path == "state/vault_manifest.json":
                content = content.replace('"revision":0', '"revision":99')
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps(
                    {
                        "encoding": "base64",
                        "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
                    }
                ).encode("utf-8"),
            )
        if method == "POST" and url.endswith("/git/trees"):
            assert body is not None
            payload = json.loads(body.decode("utf-8"))
            self._commit_counter += 1
            t_sha = _TREE1_SHA if self._commit_counter == 1 else _TREE2_SHA
            state_files = {item["path"]: item["content"] for item in payload["tree"]}
            base_entries = [] if self.drop_unrelated_in_commit else list(_initial_tree())
            self._trees[t_sha] = [
                *base_entries,
                {"path": "state", "type": "tree", "mode": "040000", "sha": _STATE_DIR_SHA},
                *[
                    {"path": p, "type": "blob", "mode": "100644", "sha": _BLOB_SHA}
                    for p in sorted(state_files)
                ],
            ]
            self._pending_files = state_files
            self._pending_tree = t_sha
            return CollectorHttpResponse(
                status_code=201,
                body=json.dumps({"sha": t_sha}).encode("utf-8"),
            )
        if method == "POST" and url.endswith("/git/commits"):
            c_sha = _C1_SHA if self._commit_counter == 1 else _C2_SHA
            self._commit_trees[c_sha] = self._pending_tree
            self._files_by_commit[c_sha] = dict(self._pending_files)
            return CollectorHttpResponse(
                status_code=201,
                body=json.dumps({"sha": c_sha}).encode("utf-8"),
            )
        if method == "PATCH" and "/git/refs/heads/" in url:
            self.rest_patch_calls += 1
            return CollectorHttpResponse(status_code=500, body=b"{}")
        if method == "POST" and url.endswith("/graphql"):
            self.graphql_calls += 1
            assert body is not None
            gql_payload = json.loads(body.decode("utf-8"))
            self.last_graphql_payload = gql_payload
            self._post_mutation_read_armed = True
            if self.graphql_mode == "ambiguous_landed":
                vars_obj = gql_payload["variables"]
                assert isinstance(vars_obj, dict)
                inp_obj = vars_obj["input"]
                assert isinstance(inp_obj, dict)
                refs_obj = inp_obj["refUpdates"]
                assert isinstance(refs_obj, list) and isinstance(refs_obj[0], dict)
                after_oid = refs_obj[0]["afterOid"]
                assert isinstance(after_oid, str)
                self.head_sha = after_oid
                raise GitHubCollectorError("Simulated 502 after GraphQL ref update landed.")
            if self.graphql_mode == "ambiguous_unchanged":
                raise GitHubCollectorError("Simulated timeout before GraphQL ref update.")
            if self.graphql_mode == "ambiguous_diverged":
                self.head_sha = _OTHER_SHA
                raise GitHubCollectorError("Simulated timeout while external commit landed.")
            if self.graphql_mode == "conflict_error":
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps({"errors": [{"message": self.graphql_error_msg}]}).encode(
                        "utf-8"
                    ),
                )
            if self.graphql_mode == "generic_error":
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps({"errors": [{"message": "internal error"}]}).encode("utf-8"),
                )
            if self.graphql_mode == "malformed_errors":
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps({"errors": []}).encode("utf-8"),
                )
            if self.graphql_mode == "null_data":
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps({"data": None}).encode("utf-8"),
                )
            if self.graphql_mode == "non_dict":
                return CollectorHttpResponse(status_code=200, body=b"[]")
            vars_obj = gql_payload["variables"]
            assert isinstance(vars_obj, dict)
            inp_obj = vars_obj["input"]
            assert isinstance(inp_obj, dict)
            refs_obj = inp_obj["refUpdates"]
            assert isinstance(refs_obj, list) and isinstance(refs_obj[0], dict)
            after_oid = refs_obj[0]["afterOid"]
            assert isinstance(after_oid, str)
            self.head_sha = after_oid
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"data": {"updateRefs": {"clientMutationId": None}}}).encode(
                    "utf-8"
                ),
            )
        return CollectorHttpResponse(status_code=404, body=b"{}")


def _client(transport: _ExactCasGitHubTransport) -> RateLimitedGitHubClient:
    return RateLimitedGitHubClient.from_policy(
        transport=transport,
        credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.FINE_GRAINED_PAT),
        policy=DiscoveryPolicy(owner="example-synth", include_public=False, max_retries=0),
        sleeper=lambda _: None,
    )


def test_1_2_12_14_exact_cas_init_subsequent_update_and_preservation() -> None:
    """Tests 1, 2, 12, 14: exact-CAS init, rev 1 update, idempotent no-op, no REST PATCH."""
    transport = _ExactCasGitHubTransport()
    storage = GitHubVaultStorage(
        client=_client(transport),
        owner="example-synth",
        repo="synth-vault",
        branch="main",
        exact_cas=True,
        expected_repo_node_id="R_vault_cas_001",
        for_production=False,
    )
    b0 = VaultStateBundle.empty(now=_T0, run_id="run_cas_001")
    h1 = storage.initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)
    assert h1.revision_id == _C1_SHA
    assert transport.rest_patch_calls == 0
    assert transport.graphql_calls == 1
    assert transport.last_graphql_payload is not None
    variables = transport.last_graphql_payload["variables"]
    assert isinstance(variables, dict)
    gql_input = variables["input"]
    assert isinstance(gql_input, dict)
    assert gql_input["repositoryId"] == "R_vault_cas_001"
    ref_updates = gql_input["refUpdates"]
    assert ref_updates == [
        {
            "name": "refs/heads/main",
            "beforeOid": _BASE_SHA,
            "afterOid": _C1_SHA,
            "force": False,
        }
    ]

    # Idempotent no-op commit does not issue GraphQL write.
    loaded, handle = storage.load_bundle()
    assert handle.revision_id == _C1_SHA
    h_noop = storage.commit_bundle(loaded, expected_revision=_C1_SHA)
    assert h_noop == handle
    assert transport.graphql_calls == 1

    # Subsequent revision advances monotonically with exact beforeOid=_C1_SHA.
    t1 = _T0 + timedelta(minutes=5)
    prof = PersonalProfile(
        id="prof_cas_01",
        full_name="Synthetic Engineer",
        headline="Systems",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=t1,
        updated_at=t1,
    )
    snap1 = loaded.knowledge.model_copy(update={"profiles": [prof]})
    b1 = loaded.model_copy(update={"knowledge": snap1}).with_updated_manifest(
        revision=1, updated_at=t1
    )
    h2 = storage.commit_bundle(b1, expected_revision=_C1_SHA)
    assert h2.revision_id == _C2_SHA
    assert transport.graphql_calls == 2
    assert transport.rest_patch_calls == 0
    loaded2, _ = storage.load_bundle()
    assert loaded2.manifest.revision == 1
    assert len(loaded2.knowledge.profiles) == 1

    # Bootstrap wrapper with require_exact_cas=True succeeds cleanly via GraphQL.
    t_boot = _ExactCasGitHubTransport()
    rep = bootstrap_remote_vault_guarded(
        client=_client(t_boot),
        policy=RemoteVaultTargetPolicy(
            expected_owner="example-synth",
            expected_repo="synth-vault",
            expected_repo_node_id="R_vault_cas_001",
            require_private=True,
            require_exact_cas=True,
            for_production=False,
        ),
        now=_T0,
        run_id="run_cas_boot_01",
        expected_base_commit_sha=_BASE_SHA,
    )
    assert rep.status == "initialized"
    assert rep.revision_id == _C1_SHA
    assert t_boot.rest_patch_calls == 0
    assert t_boot.graphql_calls == 1
    assert frozenset(rep.file_paths) == ALLOWED_VAULT_WRITE_PATHS


def test_3_4_5_6_7_conflicts_identity_public_oids_and_graphql_errors() -> None:
    """Tests 3, 4, 5, 6, 7: conflict, identity/public checks, bad OIDs, GraphQL errors."""
    # Concurrent conflict in GraphQL response -> StaleRevisionError.
    t_conf = _ExactCasGitHubTransport(graphql_mode="conflict_error")
    s_conf = GitHubVaultStorage(
        client=_client(t_conf),
        owner="example-synth",
        repo="synth-vault",
        exact_cas=True,
        for_production=False,
    )
    with pytest.raises(StaleRevisionError):
        s_conf.initialize_empty_vault(
            VaultStateBundle.empty(now=_T0, run_id="run_cas_002"),
            expected_base_commit_sha=_BASE_SHA,
        )

    # Non-conflict GraphQL errors and malformed response structures -> GitHubResponseError.
    for mode in ("generic_error", "malformed_errors", "null_data", "non_dict"):
        t_err = _ExactCasGitHubTransport(graphql_mode=mode)
        with pytest.raises(GitHubResponseError):
            execute_graphql_exact_cas_ref_update(
                _client(t_err),
                cas_input=GitHubExactCasMutationInput(
                    repository_id="R_vault_cas_001",
                    branch="main",
                    qualified_ref="refs/heads/main",
                    before_oid=_BASE_SHA,
                    after_oid=_C1_SHA,
                    force=False,
                ),
                for_production=False,
            )

    # Wrong branch, force=True, invalid OIDs, and no-op OIDs rejected.
    for bad_input in (
        GitHubExactCasMutationInput(
            repository_id="R_vault_cas_001",
            branch="main",
            qualified_ref="refs/heads/main",
            before_oid=_BASE_SHA,
            after_oid=_C1_SHA,
            force=True,
        ),
        GitHubExactCasMutationInput(
            repository_id="R_vault_cas_001",
            branch="main",
            qualified_ref="refs/heads/other",
            before_oid=_BASE_SHA,
            after_oid=_C1_SHA,
            force=False,
        ),
        GitHubExactCasMutationInput(
            repository_id="R_vault_cas_001",
            branch="main",
            qualified_ref="refs/heads/main",
            before_oid="bad-oid",
            after_oid=_C1_SHA,
            force=False,
        ),
        GitHubExactCasMutationInput(
            repository_id="R_vault_cas_001",
            branch="main",
            qualified_ref="refs/heads/main",
            before_oid=_BASE_SHA,
            after_oid=_BASE_SHA,
            force=False,
        ),
    ):
        with pytest.raises(StorageError):
            execute_graphql_exact_cas_ref_update(
                _client(_ExactCasGitHubTransport()),
                cas_input=bad_input,
                for_production=False,
            )

    # Wrong repo node_id, public repo, and truncated tree rejected.
    for bad_t in (
        _ExactCasGitHubTransport(node_id="R_wrong"),
        _ExactCasGitHubTransport(private=False, visibility="public"),
        _ExactCasGitHubTransport(truncated_tree=True),
    ):
        st = GitHubVaultStorage(
            client=_client(bad_t),
            owner="example-synth",
            repo="synth-vault",
            exact_cas=True,
            expected_repo_node_id="R_vault_cas_001",
            for_production=False,
        )
        with pytest.raises(StorageError):
            st.initialize_empty_vault(
                VaultStateBundle.empty(now=_T0, run_id="run_cas_003"),
                expected_base_commit_sha=_BASE_SHA,
            )


def test_8_9_10_11_13_ambiguity_reconciliation_readback_and_prod_lockout() -> None:
    """Tests 8, 9, 10, 11, 13: ambiguous landed/unchanged/diverged, readback fail, prod guard."""
    b0 = VaultStateBundle.empty(now=_T0, run_id="run_cas_amb")

    # 8. Ambiguous write where prepared commit actually landed -> verified & reconciled cleanly.
    t_landed = _ExactCasGitHubTransport(graphql_mode="ambiguous_landed")
    s_landed = GitHubVaultStorage(
        client=_client(t_landed),
        owner="example-synth",
        repo="synth-vault",
        exact_cas=True,
        for_production=False,
    )
    h_landed = s_landed.initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)
    assert h_landed.revision_id == _C1_SHA
    assert t_landed.graphql_calls == 1

    # 9. Ambiguous write where HEAD stayed at _BASE_SHA -> StaleRevisionError (no retry).
    t_unchanged = _ExactCasGitHubTransport(graphql_mode="ambiguous_unchanged")
    s_unchanged = GitHubVaultStorage(
        client=_client(t_unchanged),
        owner="example-synth",
        repo="synth-vault",
        exact_cas=True,
        for_production=False,
    )
    with pytest.raises(StaleRevisionError, match="HEAD unchanged"):
        s_unchanged.initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)
    assert t_unchanged.graphql_calls == 1

    # 10. Ambiguous write where external commit advanced HEAD -> StaleRevisionError.
    t_div = _ExactCasGitHubTransport(graphql_mode="ambiguous_diverged")
    s_div = GitHubVaultStorage(
        client=_client(t_div),
        owner="example-synth",
        repo="synth-vault",
        exact_cas=True,
        for_production=False,
    )
    with pytest.raises(StaleRevisionError, match="advanced vault HEAD"):
        s_div.initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)

    # 11. Readback unavailable after ambiguous write, post-write HEAD mismatch, corrupt/dropped.
    t_unavail = _ExactCasGitHubTransport(
        graphql_mode="ambiguous_unchanged",
        fail_post_head_read=True,
    )
    with pytest.raises(StorageError, match="readback unavailable"):
        GitHubVaultStorage(
            client=_client(t_unavail),
            owner="example-synth",
            repo="synth-vault",
            exact_cas=True,
            for_production=False,
        ).initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)

    t_post_head = _ExactCasGitHubTransport(post_head_override=_OTHER_SHA)
    with pytest.raises(StorageError, match="HEAD contradicts"):
        GitHubVaultStorage(
            client=_client(t_post_head),
            owner="example-synth",
            repo="synth-vault",
            exact_cas=True,
            for_production=False,
        ).initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)

    t_corrupt = _ExactCasGitHubTransport(corrupt_prepared_content=True)
    with pytest.raises(StorageError, match="contradicts expected state"):
        GitHubVaultStorage(
            client=_client(t_corrupt),
            owner="example-synth",
            repo="synth-vault",
            exact_cas=True,
            for_production=False,
        ).initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)

    t_drop = _ExactCasGitHubTransport(drop_unrelated_in_commit=True)
    with pytest.raises(StorageError, match="unrelated repository entries altered"):
        GitHubVaultStorage(
            client=_client(t_drop),
            owner="example-synth",
            repo="synth-vault",
            exact_cas=True,
            for_production=False,
        ).initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)

    # 13. Production-disabled lockout on all exact-CAS entry points (zero secret leaks).
    with pytest.raises(ReleaseError) as exc_gql:
        execute_graphql_exact_cas_ref_update(
            _client(_ExactCasGitHubTransport()),
            cas_input=GitHubExactCasMutationInput(
                repository_id="R_vault_cas_001",
                branch="main",
                qualified_ref="refs/heads/main",
                before_oid=_BASE_SHA,
                after_oid=_C1_SHA,
                force=False,
            ),
            for_production=True,
        )
    assert exc_gql.value.code == "PRODUCTION_VAULT_MUTATION_DISABLED"
    assert _SECRET_CANARY not in str(exc_gql.value)

    s_prod = GitHubVaultStorage(
        client=_client(_ExactCasGitHubTransport()),
        owner="example-synth",
        repo="synth-vault",
        exact_cas=True,
        for_production=True,
    )
    with pytest.raises(ReleaseError) as exc_init:
        s_prod.initialize_empty_vault(b0, expected_base_commit_sha=_BASE_SHA)
    assert exc_init.value.code == "PRODUCTION_VAULT_MUTATION_DISABLED"
    with pytest.raises(ReleaseError) as exc_commit:
        s_prod.commit_bundle(b0, expected_revision=_BASE_SHA)
    assert exc_commit.value.code == "PRODUCTION_VAULT_MUTATION_DISABLED"


def test_15_bootstrap_remote_vault_guarded_exact_cas_sanitization() -> None:
    """Test 15: guarded exact-CAS bootstrap init, 6 files, 1 GraphQL write, 0 REST PATCH."""
    transport = _ExactCasGitHubTransport()
    rep = bootstrap_remote_vault_guarded(
        client=_client(transport),
        policy=RemoteVaultTargetPolicy(
            expected_owner="example-synth",
            expected_repo="synth-vault",
            expected_repo_node_id="R_vault_cas_001",
            require_private=True,
            require_exact_cas=True,
            for_production=False,
        ),
        now=_T0,
        run_id="run_safe_002",
        expected_base_commit_sha=_BASE_SHA,
    )
    assert rep.status == "initialized"
    assert rep.revision == 0
    assert frozenset(rep.file_paths) == ALLOWED_VAULT_WRITE_PATHS
    assert _SECRET_CANARY not in repr(rep)
    assert transport.graphql_calls == 1
    assert transport.rest_patch_calls == 0
    assert rep.revision_id == _C1_SHA

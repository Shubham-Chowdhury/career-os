"""Regression tests Groups A-E + fresh-process imports for vault bootstrap (`017-A1`)."""

from __future__ import annotations

import ast
import base64
import json
import re
import subprocess
import sys
import textwrap
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.collectors.transport import RateLimitedGitHubClient
from careeros.errors import (
    GitHubResponseError,
    KnowledgeValidationError,
    ReleaseError,
    StaleRevisionError,
    StorageError,
)
from careeros.git_oid import is_valid_git_oid
from careeros.release.provider import is_valid_git_oid as provider_is_valid_git_oid
from careeros.vault.bootstrap import (
    PrivateVaultQualificationReport,
    ReadOnlyGitHubTransport,
    RemoteVaultTargetPolicy,
    bootstrap_local_vault,
    bootstrap_remote_vault_guarded,
    build_canonical_initial_bundle,
    qualify_private_vault_readonly,
    verify_remote_vault_repository,
)
from careeros.vault.models import ALLOWED_VAULT_WRITE_PATHS, VAULT_SCHEMA_VERSION

_T0 = datetime(2026, 12, 26, 14, 0, tzinfo=UTC)
_BASE_SHA = "1" * 40
_TREE_SHA = "2" * 40
_NEW_TREE_SHA = "3" * 40
_NEW_COMMIT_SHA = "4" * 40
_UNREL_SHA_1 = "a" * 40
_UNREL_SHA_2 = "b" * 40
_UNREL_SHA_3 = "c" * 40
_UNREL_SHA_4 = "d" * 40
_STATE_DIR_SHA = "e" * 40
_BLOB_SHA = "f" * 40
_SECRET_CANARY = "ghp_secret_vault_canary_do_not_leak_999"


def _realistic_initial_tree() -> list[dict[str, str]]:
    return [
        {"path": "README.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA_1},
        {"path": "OWNER_INPUTS.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA_2},
        {"path": "certificates", "type": "tree", "mode": "040000", "sha": _UNREL_SHA_3},
        {"path": "certificates/raw", "type": "tree", "mode": "040000", "sha": _UNREL_SHA_4},
        {
            "path": "certificates/raw/cert.pdf",
            "type": "blob",
            "mode": "100644",
            "sha": _UNREL_SHA_1,
        },
    ]


class _MockRemoteVaultTransport:
    def __init__(
        self,
        *,
        owner: str = "example-synth",
        repo: str = "synth-vault",
        node_id: str | None = "R_vault_001",
        private: bool = True,
        visibility: str = "private",
        head_sha: str = _BASE_SHA,
        commit_tree_sha: str = _TREE_SHA,
        tree_entries: Sequence[object] | None = None,
        truncated: bool = False,
        repo_status: int = 200,
        ref_status: int = 200,
        patch_status: int = 200,
        patch_error: Exception | None = None,
        commit_resp_sha: str = _NEW_COMMIT_SHA,
        post_write_mode: str = "preserve",
        corrupt_readback: bool = False,
        contradictory_readback: bool = False,
        raw_repo_override: object | None = None,
        raw_tree_override: object | None = None,
    ) -> None:
        self._owner = owner
        self._repo = repo
        self._node_id = node_id
        self._private = private
        self._visibility = visibility
        self._head_sha = head_sha
        self._commit_tree_sha = commit_tree_sha
        self._tree_entries = (
            list(tree_entries) if tree_entries is not None else _realistic_initial_tree()
        )
        self._truncated = truncated
        self._repo_status = repo_status
        self._ref_status = ref_status
        self._patch_status = patch_status
        self._patch_error = patch_error
        self._commit_resp_sha = commit_resp_sha
        self._post_write_mode = post_write_mode
        self._corrupt_readback = corrupt_readback
        self._contradictory_readback = contradictory_readback
        self._raw_repo_override = raw_repo_override
        self._raw_tree_override = raw_tree_override
        self._written_files: dict[str, str] = {}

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
            if self._repo_status != 200:
                return CollectorHttpResponse(status_code=self._repo_status, body=b"{}")
            if self._raw_repo_override is not None:
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps(self._raw_repo_override).encode("utf-8"),
                )
            repo_payload: dict[str, object] = {
                "name": self._repo,
                "owner": {"login": self._owner},
                "private": self._private,
                "visibility": self._visibility,
            }
            if self._node_id is not None:
                repo_payload["node_id"] = self._node_id
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps(repo_payload).encode("utf-8"),
            )
        if method == "GET" and "/git/ref/heads/" in url:
            if self._ref_status != 200:
                return CollectorHttpResponse(status_code=self._ref_status, body=b"{}")
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"object": {"sha": self._head_sha}}).encode("utf-8"),
            )
        if method == "GET" and "/git/commits/" in url:
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"tree": {"sha": self._commit_tree_sha}}).encode("utf-8"),
            )
        if method == "GET" and "/git/trees/" in url:
            if self._raw_tree_override is not None:
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps(self._raw_tree_override).encode("utf-8"),
                )
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"tree": self._tree_entries, "truncated": self._truncated}).encode(
                    "utf-8"
                ),
            )
        if method == "GET" and "/contents/" in url:
            path = url.split("/contents/", 1)[1].split("?", 1)[0]
            content = self._written_files.get(path)
            if content is None:
                return CollectorHttpResponse(status_code=404, body=b"{}")
            if self._corrupt_readback and path == "state/execution_state.json":
                content = content.replace("initialized", "tampered")
            elif self._contradictory_readback:
                alt = build_canonical_initial_bundle(now=_T0, run_id="run_other_001").all_files()
                content = alt[path]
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
            self._written_files = {item["path"]: item["content"] for item in payload["tree"]}
            return CollectorHttpResponse(
                status_code=201,
                body=json.dumps({"sha": _NEW_TREE_SHA}).encode("utf-8"),
            )
        if method == "POST" and url.endswith("/git/commits"):
            return CollectorHttpResponse(
                status_code=201,
                body=json.dumps({"sha": self._commit_resp_sha}).encode("utf-8"),
            )
        if method == "PATCH" and "/git/refs/heads/" in url:
            if self._patch_error is not None:
                raise self._patch_error
            if self._patch_status == 200:
                self._head_sha = self._commit_resp_sha
                state_entries = [
                    {"path": "state", "type": "tree", "mode": "040000", "sha": _STATE_DIR_SHA},
                    *[
                        {
                            "path": p,
                            "type": "blob",
                            "mode": "100644",
                            "sha": _BLOB_SHA,
                        }
                        for p in sorted(self._written_files)
                    ],
                ]
                base_entries = list(self._tree_entries)
                if self._post_write_mode == "equal_count_replace":
                    base_entries[0] = {
                        "path": "UNEXPECTED.md",
                        "type": "blob",
                        "mode": "100644",
                        "sha": _UNREL_SHA_1,
                    }
                elif self._post_write_mode == "equal_count_modify_sha":
                    first_entry = base_entries[0]
                    assert isinstance(first_entry, dict)
                    base_entries[0] = {**first_entry, "sha": _UNREL_SHA_2}
                elif self._post_write_mode == "modify_mode":
                    first_entry = base_entries[0]
                    assert isinstance(first_entry, dict)
                    base_entries[0] = {**first_entry, "mode": "100755"}
                self._tree_entries = [*base_entries, *state_entries]
            return CollectorHttpResponse(
                status_code=self._patch_status,
                body=json.dumps({"object": {"sha": self._head_sha}}).encode("utf-8"),
            )
        return CollectorHttpResponse(status_code=404, body=b"{}")


def _make_client(transport: _MockRemoteVaultTransport) -> RateLimitedGitHubClient:
    return RateLimitedGitHubClient.from_policy(
        transport=transport,
        credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.FINE_GRAINED_PAT),
        policy=DiscoveryPolicy(owner="example-synth", include_public=False),
        sleeper=lambda _: None,
    )


def test_fix001_fix002_git_oid_and_fresh_subprocess_imports() -> None:
    """FIX-001/002: shared leaf git_oid validator + fresh Python subprocess import orders."""
    assert is_valid_git_oid("a" * 40)
    assert is_valid_git_oid("0123456789abcdef" * 2 + "01234567")
    assert not is_valid_git_oid("A" * 40)
    assert not is_valid_git_oid("a" * 39)
    assert not is_valid_git_oid("g" * 40)
    assert provider_is_valid_git_oid is is_valid_git_oid

    import_orders = [
        (
            "careeros.automation.candidate",
            "careeros.cv.eligibility",
            "careeros.certificates.integration",
            "careeros.vault.bootstrap",
            "careeros.release.provider",
            "careeros.cli",
        ),
        (
            "careeros.vault.bootstrap",
            "careeros.release.provider",
            "careeros.cv.eligibility",
            "careeros.certificates.integration",
            "careeros.automation.candidate",
            "careeros.cli",
        ),
        (
            "careeros.cli",
            "careeros.release.provider",
            "careeros.vault.bootstrap",
            "careeros.automation.candidate",
        ),
    ]
    for order in import_orders:
        code = "; ".join(f"import {mod}" for mod in order)
        res = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert res.returncode == 0, f"Fresh import order {order} failed."


def test_group_a_canonical_initial_bundle_and_local_bootstrap(tmp_path: Path) -> None:
    """Group A: exact 6 files, rev 0, zero fabricated records, safe repeat, unrelated kept."""
    bundle = build_canonical_initial_bundle(now=_T0, run_id="run_boot_001")
    files = bundle.all_files()
    assert frozenset(files) == ALLOWED_VAULT_WRITE_PATHS
    assert bundle.manifest.schema_version == VAULT_SCHEMA_VERSION
    assert bundle.manifest.revision == 0
    assert bundle.checkpoint.last_successful_full_reconciliation is None
    assert not bundle.knowledge.profiles
    assert not bundle.knowledge.projects
    assert not bundle.knowledge.certifications
    assert not bundle.knowledge.claims

    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()
    (vault_dir / "OWNER_INPUTS.md").write_text("# Private planning\n", encoding="utf-8")
    (vault_dir / "certificates" / "raw").mkdir(parents=True)
    (vault_dir / "certificates" / "raw" / "cert.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")

    rep1 = bootstrap_local_vault(vault_dir, now=_T0, run_id="run_boot_001")
    assert rep1.status == "initialized"
    assert rep1.mutated is True
    assert rep1.revision == 0
    assert rep1.reconciliation_completed is False
    assert rep1.production_publishing_enabled is False
    assert (vault_dir / "OWNER_INPUTS.md").read_text(encoding="utf-8") == "# Private planning\n"
    assert (vault_dir / "certificates" / "raw" / "cert.pdf").is_file()

    rep2 = bootstrap_local_vault(vault_dir, now=_T0, run_id="run_boot_002", allow_existing=True)
    assert rep2.status == "already_initialized"
    assert rep2.mutated is False
    assert rep2.manifest_digest == rep1.manifest_digest


def test_group_b_invalid_destinations_and_symlinks_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Group B: existing vault, partial init, unexpected files, symlinks, malformed inputs."""
    with pytest.raises(KnowledgeValidationError):
        build_canonical_initial_bundle(now=datetime(2026, 12, 26, 14, 0), run_id="run_naive_01")
    with pytest.raises(KnowledgeValidationError):
        build_canonical_initial_bundle(now=_T0, run_id="bad_run")

    v1 = tmp_path / "existing"
    bootstrap_local_vault(v1, now=_T0, run_id="run_boot_010")
    with pytest.raises(StorageError):
        bootstrap_local_vault(v1, now=_T0, run_id="run_boot_011", allow_existing=False)

    v2 = tmp_path / "partial"
    (v2 / "state").mkdir(parents=True)
    (v2 / "state" / "vault_manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(StorageError):
        bootstrap_local_vault(v2, now=_T0, run_id="run_boot_012")

    v3 = tmp_path / "unexpected"
    (v3 / "state").mkdir(parents=True)
    (v3 / "state" / "rogue.json").write_text("{}", encoding="utf-8")
    with pytest.raises(StorageError):
        bootstrap_local_vault(v3, now=_T0, run_id="run_boot_013")

    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    v4 = tmp_path / "symlink_file"
    (v4 / "state").mkdir(parents=True)
    (v4 / "state" / "knowledge_snapshot.json").symlink_to(outside)
    with pytest.raises(StorageError):
        bootstrap_local_vault(v4, now=_T0, run_id="run_boot_014")

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(StorageError):
        bootstrap_local_vault(sym_root, now=_T0, run_id="run_boot_015")

    sym_state = tmp_path / "sym_state_vault"
    sym_state.mkdir()
    (sym_state / "state").symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(StorageError):
        bootstrap_local_vault(sym_state, now=_T0, run_id="run_boot_016")

    file_state = tmp_path / "file_state_vault"
    file_state.mkdir()
    (file_state / "state").write_text("not-a-dir", encoding="utf-8")
    with pytest.raises(StorageError):
        bootstrap_local_vault(file_state, now=_T0, run_id="run_boot_017")

    # Dangling symlink at state/ rejected.
    dangling = tmp_path / "dangling_vault"
    dangling.mkdir()
    (dangling / "state").symlink_to(tmp_path / "missing_target_dir")
    with pytest.raises(StorageError):
        bootstrap_local_vault(dangling, now=_T0, run_id="run_boot_018")

    # Empty state/ directory is treated as uninitialized and succeeds.
    empty_state = tmp_path / "empty_state_dir"
    (empty_state / "state").mkdir(parents=True)
    rep_empty = bootstrap_local_vault(empty_state, now=_T0, run_id="run_boot_019")
    assert rep_empty.status == "initialized"

    # OSError reading a managed file fails closed with StorageError.
    def _raise_oserror(self: Path, *args: object, **kwargs: object) -> str:
        del self, args, kwargs
        raise OSError("simulated read failure")

    monkeypatch.setattr(Path, "read_text", _raise_oserror)
    with pytest.raises(StorageError):
        bootstrap_local_vault(empty_state, now=_T0, run_id="run_boot_020")


def test_group_c1_remote_repo_and_tree_validation() -> None:
    """Group C1: identity, public target, malformed responses, unsafe paths, and tree checks."""
    policy = RemoteVaultTargetPolicy(
        expected_owner="example-synth",
        expected_repo="synth-vault",
        expected_repo_node_id="R_vault_001",
        require_private=True,
        require_exact_cas=False,
        allow_simulated_rest_mutation=True,
        for_production=False,
    )

    for bad_transport in (
        _MockRemoteVaultTransport(private=False, visibility="public"),
        _MockRemoteVaultTransport(owner="other-owner"),
        _MockRemoteVaultTransport(node_id="R_wrong_999"),
        _MockRemoteVaultTransport(truncated=True),
        _MockRemoteVaultTransport(repo_status=404),
        _MockRemoteVaultTransport(ref_status=404),
        _MockRemoteVaultTransport(
            tree_entries=[
                {
                    "path": "state/vault_manifest.json",
                    "type": "blob",
                    "mode": "100644",
                    "sha": _BLOB_SHA,
                }
            ]
        ),
        _MockRemoteVaultTransport(
            tree_entries=[
                {"path": "state/extra.json", "type": "blob", "mode": "100644", "sha": _BLOB_SHA}
            ]
        ),
        _MockRemoteVaultTransport(
            tree_entries=[
                {
                    "path": "state/vault_manifest.json",
                    "type": "blob",
                    "mode": "120000",
                    "sha": _BLOB_SHA,
                }
            ]
        ),
        _MockRemoteVaultTransport(
            tree_entries=[
                {"path": "state", "type": "blob", "mode": "100644", "sha": _STATE_DIR_SHA}
            ]
        ),
        _MockRemoteVaultTransport(
            tree_entries=[
                {"path": "README.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA_1},
                {"path": "README.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA_1},
            ]
        ),
    ):
        with pytest.raises(StorageError):
            verify_remote_vault_repository(_make_client(bad_transport), policy=policy)

    # Owner/name mismatch where URL hits expected path but payload reports wrong owner.
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(
                _MockRemoteVaultTransport(
                    raw_repo_override={
                        "name": "synth-vault",
                        "owner": {"login": "rogue-owner"},
                        "node_id": "R_vault_001",
                        "private": True,
                        "visibility": "private",
                    }
                )
            ),
            policy=policy,
        )

    for bad_resp_transport in (
        _MockRemoteVaultTransport(raw_repo_override=["not-a-dict"]),
        _MockRemoteVaultTransport(raw_tree_override={"truncated": False}),
        _MockRemoteVaultTransport(node_id=None),
        _MockRemoteVaultTransport(head_sha="not-a-git-oid"),
        _MockRemoteVaultTransport(commit_tree_sha="bad-tree-oid"),
        _MockRemoteVaultTransport(
            tree_entries=[{"path": "", "type": "blob", "mode": "100644", "sha": _BLOB_SHA}]
        ),
        _MockRemoteVaultTransport(
            tree_entries=[{"path": "/abs.txt", "type": "blob", "mode": "100644", "sha": _BLOB_SHA}]
        ),
        _MockRemoteVaultTransport(
            tree_entries=[{"path": "../escape", "type": "blob", "mode": "100644", "sha": _BLOB_SHA}]
        ),
        _MockRemoteVaultTransport(tree_entries=["not-a-dict"]),
    ):
        with pytest.raises(GitHubResponseError):
            verify_remote_vault_repository(_make_client(bad_resp_transport), policy=policy)


def test_group_c2_remote_bootstrap_stale_ambiguity_and_readback() -> None:
    """Group C2: stale rev, ambiguous PATCH, schema-invalid/contradictory readback, tampering."""
    policy = RemoteVaultTargetPolicy(
        expected_owner="example-synth",
        expected_repo="synth-vault",
        expected_repo_node_id="R_vault_001",
        require_private=True,
        require_exact_cas=False,
        allow_simulated_rest_mutation=True,
        for_production=False,
    )

    with pytest.raises(StaleRevisionError):
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport()),
            policy=policy,
            now=_T0,
            run_id="run_rem_001",
            expected_base_commit_sha="9" * 40,
        )

    with pytest.raises(StorageError):
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport(commit_resp_sha=_BASE_SHA)),
            policy=policy,
            now=_T0,
            run_id="run_rem_002",
            expected_base_commit_sha=_BASE_SHA,
        )

    for tamper_mode in ("equal_count_replace", "equal_count_modify_sha", "modify_mode"):
        with pytest.raises(StorageError):
            bootstrap_remote_vault_guarded(
                client=_make_client(_MockRemoteVaultTransport(post_write_mode=tamper_mode)),
                policy=policy,
                now=_T0,
                run_id="run_rem_tamper",
                expected_base_commit_sha=_BASE_SHA,
            )

    # Schema-invalid readback raises KnowledgeValidationError with sanitized message.
    with pytest.raises(
        KnowledgeValidationError,
        match="Vault state bundle failed schema or digest validation.",
    ):
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport(corrupt_readback=True)),
            policy=policy,
            now=_T0,
            run_id="run_rem_corrupt",
            expected_base_commit_sha=_BASE_SHA,
        )

    # Schema-valid but contradictory readback raises StorageError.
    with pytest.raises(StorageError, match="Post-write remote vault readback verification failed."):
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport(contradictory_readback=True)),
            policy=policy,
            now=_T0,
            run_id="run_rem_contradict",
            expected_base_commit_sha=_BASE_SHA,
        )

    with pytest.raises(StaleRevisionError):
        bootstrap_remote_vault_guarded(
            client=_make_client(
                _MockRemoteVaultTransport(patch_error=GitHubResponseError("timeout"))
            ),
            policy=policy,
            now=_T0,
            run_id="run_rem_004",
            expected_base_commit_sha=_BASE_SHA,
        )


def test_group_c3_remote_bootstrap_success_and_repeat_refusal() -> None:
    """Group C3: valid realistic remote bootstrap, safe repeat, and allow_existing=False."""
    policy = RemoteVaultTargetPolicy(
        expected_owner="example-synth",
        expected_repo="synth-vault",
        expected_repo_node_id="R_vault_001",
        require_private=True,
        require_exact_cas=False,
        allow_simulated_rest_mutation=True,
        for_production=False,
    )

    ok_transport = _MockRemoteVaultTransport()
    rep = bootstrap_remote_vault_guarded(
        client=_make_client(ok_transport),
        policy=policy,
        now=_T0,
        run_id="run_rem_005",
        expected_base_commit_sha=_BASE_SHA,
    )
    assert rep.status == "initialized"
    assert rep.revision_id == _NEW_COMMIT_SHA
    assert rep.mutated is True

    rep_repeat = bootstrap_remote_vault_guarded(
        client=_make_client(ok_transport),
        policy=policy,
        now=_T0,
        run_id="run_rem_006",
        expected_base_commit_sha=_NEW_COMMIT_SHA,
        allow_existing=True,
    )
    assert rep_repeat.status == "already_initialized"
    assert rep_repeat.mutated is False

    with pytest.raises(StorageError, match="already initialized"):
        bootstrap_remote_vault_guarded(
            client=_make_client(ok_transport),
            policy=policy,
            now=_T0,
            run_id="run_rem_007",
            expected_base_commit_sha=_NEW_COMMIT_SHA,
            allow_existing=False,
        )


def test_group_d_execution_safeguards_and_sanitization() -> None:
    """Group D: production lockout, private lockout, CAS/REST lockout, zero secret leaks."""
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(_MockRemoteVaultTransport()),
            policy=RemoteVaultTargetPolicy(
                expected_owner="example-synth",
                expected_repo="synth-vault",
                require_private=False,
            ),
        )

    with pytest.raises(ReleaseError) as exc_prod:
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport()),
            policy=RemoteVaultTargetPolicy(
                expected_owner="example-synth",
                expected_repo="synth-vault",
                for_production=True,
            ),
            now=_T0,
            run_id="run_safe_001",
            expected_base_commit_sha=_BASE_SHA,
        )
    assert exc_prod.value.code == "PRODUCTION_VAULT_BOOTSTRAP_DISABLED"
    assert _SECRET_CANARY not in str(exc_prod.value)

    with pytest.raises(StorageError) as exc_rest:
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport()),
            policy=RemoteVaultTargetPolicy(
                expected_owner="example-synth",
                expected_repo="synth-vault",
                for_production=False,
                require_exact_cas=False,
                allow_simulated_rest_mutation=False,
            ),
            now=_T0,
            run_id="run_safe_003",
            expected_base_commit_sha=_BASE_SHA,
        )
    assert _SECRET_CANARY not in str(exc_rest.value)


def test_group_e_private_workflow_template_privacy_and_ast() -> None:
    """Group E: template isolation, unresolved placeholder, heredoc AST, and safety checks."""
    repo_root = Path(__file__).resolve().parents[1]
    public_workflows = {p.name for p in (repo_root / ".github" / "workflows").glob("*.yml")}
    assert "career-vault-bootstrap.yml" not in public_workflows
    assert "vault-bootstrap.yml" not in public_workflows
    assert "vault-bootstrap-qualify.yml" not in public_workflows

    tpl = (repo_root / "docs" / "templates" / "career-vault-bootstrap.yml").read_text(
        encoding="utf-8"
    )
    ci_yml = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    setup_pins = re.findall(r"actions/setup-python@[0-9a-f]{40}", ci_yml)
    assert setup_pins
    assert setup_pins[0] in tpl
    assert "workflow_dispatch:" in tpl
    assert "\n  schedule:" not in tpl
    assert "\n  push:" not in tpl
    assert "\n  pull_request:" not in tpl
    assert 'CAREEROS_APP_SHA: "REPLACE_WITH_CI_VERIFIED_40_HEX_CAREEROS_COMMIT_SHA"' in tpl
    assert "CONFIRM_READONLY_BOOTSTRAP_QUALIFICATION" in tpl
    assert "EXPECTED_VAULT_OWNER: ${{ vars.CAREEROS_VAULT_EXPECTED_OWNER }}" in tpl
    assert "EXPECTED_VAULT_NODE_ID: ${{ vars.CAREEROS_VAULT_EXPECTED_NODE_ID }}" in tpl
    assert "contents: read" in tpl
    assert "contents: write" not in tpl
    assert "persist-credentials: false" in tpl
    assert "--require-hashes" in tpl
    assert "upload-artifact" not in tpl
    assert "actions/cache" not in tpl
    assert "ACTIONS_STEP_DEBUG" not in tpl
    assert 'PRODUCTION_PUBLISHING_ENABLED: "false"' in tpl
    assert 'PRODUCTION_SCHEDULING_ENABLED: "false"' in tpl
    assert "qualify_private_vault_readonly" in tpl
    assert "${{ inputs." not in tpl.split("steps:", 1)[1]

    # Parse every embedded Python heredoc block via ast.parse().
    heredocs = re.findall(r"python3?\s+-\s+<<\s+'PYEOF'\r?\n(.*?)\r?\n\s*PYEOF", tpl, flags=re.S)
    assert len(heredocs) >= 1
    for block in heredocs:
        ast.parse(textwrap.dedent(block))


def test_group_f1_readonly_transport_rejects_mutation_methods() -> None:
    """Group F1: read-only transport rejects HTTP mutation methods before inner transport."""
    transport = _MockRemoteVaultTransport(node_id="node-vault-1")
    ro = ReadOnlyGitHubTransport(transport)
    for method in ("POST", "PATCH", "PUT", "DELETE"):
        with pytest.raises(StorageError, match="forbids mutation"):
            ro.request(
                method,
                "https://api.github.com/repos/example-synth/synth-vault/git/refs",
                headers={},
                timeout_seconds=10.0,
                max_response_bytes=1024,
            )
    assert ro.read_requests == 0


def test_group_f2_readonly_transport_rejects_get_with_body() -> None:
    """Group F2: read-only transport rejects GET requests carrying a body."""
    transport = _MockRemoteVaultTransport(node_id="node-vault-1")
    ro = ReadOnlyGitHubTransport(transport)
    with pytest.raises(StorageError, match="forbids mutation"):
        ro.request(
            "GET",
            "https://api.github.com/repos/example-synth/synth-vault",
            headers={},
            timeout_seconds=10.0,
            max_response_bytes=1024,
            body=b"{}",
        )
    assert ro.read_requests == 0


def test_group_f3_qualify_uninitialized_private_vault_and_sanitized_output() -> None:
    """Group F3: uninitialized private vault qualifies read-only with sanitized output."""
    transport = _MockRemoteVaultTransport(node_id="node-vault-1")
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    report = qualify_private_vault_readonly(
        transport=transport,
        credential=cred,
        policy=RemoteVaultTargetPolicy(
            expected_owner="example-synth",
            expected_repo="synth-vault",
            expected_branch="main",
            expected_repo_node_id="node-vault-1",
            require_private=True,
            require_exact_cas=True,
            allow_simulated_rest_mutation=False,
            for_production=True,
        ),
        now=_T0,
        run_id="run_qualify_001",
    )
    assert isinstance(report, PrivateVaultQualificationReport)
    assert report.status == "qualified_uninitialized"
    assert report.visibility == "private"
    assert report.vault_state == "uninitialized"
    assert report.canonical_bundle_revision == 0
    assert report.canonical_file_count == 6
    assert report.unrelated_files_count == 5
    assert report.read_only_enforced is True
    assert report.mutated is False
    assert report.production_publishing_enabled is False
    assert report.production_scheduling_enabled is False

    serialized = report.model_dump_json()
    for sensitive in (
        _SECRET_CANARY,
        "example-synth",
        "synth-vault",
        "node-vault-1",
        "README.md",
        "OWNER_INPUTS.md",
    ):
        assert sensitive not in serialized
        assert sensitive not in repr(report)


def test_group_f4_qualify_initialized_private_vault_and_refuse_when_disallowed() -> None:
    """Group F4: initialized vault qualifies via readback and fails if allow_initialized=False."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    init_transport = _MockRemoteVaultTransport(node_id="node-vault-1")
    init_client = RateLimitedGitHubClient(transport=init_transport, credential=cred)
    bootstrap_remote_vault_guarded(
        client=init_client,
        policy=RemoteVaultTargetPolicy(
            expected_owner="example-synth",
            expected_repo="synth-vault",
            expected_repo_node_id="node-vault-1",
            for_production=False,
            require_exact_cas=False,
            allow_simulated_rest_mutation=True,
        ),
        now=_T0,
        run_id="run_qualify_init_005",
        expected_base_commit_sha=_BASE_SHA,
    )
    init_report = qualify_private_vault_readonly(
        transport=init_transport,
        credential=cred,
        policy=RemoteVaultTargetPolicy(
            expected_owner="example-synth",
            expected_repo="synth-vault",
            expected_repo_node_id="node-vault-1",
        ),
        now=_T0,
        run_id="run_qualify_006",
    )
    assert init_report.status == "qualified_initialized"
    assert init_report.mutated is False

    with pytest.raises(StorageError, match="already initialized"):
        qualify_private_vault_readonly(
            transport=init_transport,
            credential=cred,
            policy=RemoteVaultTargetPolicy(
                expected_owner="example-synth",
                expected_repo="synth-vault",
                expected_repo_node_id="node-vault-1",
            ),
            now=_T0,
            run_id="run_qualify_007",
            allow_initialized=False,
        )


def test_group_f5_qualify_rejects_identity_missing_identity_and_non_private() -> None:
    """Group F5: qualification rejects missing node_id, require_private=False, and mismatches."""
    transport = _MockRemoteVaultTransport(node_id="node-vault-1")
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)

    with pytest.raises(StorageError, match="expected_repo_node_id"):
        qualify_private_vault_readonly(
            transport=transport,
            credential=cred,
            policy=RemoteVaultTargetPolicy(
                expected_owner="example-synth",
                expected_repo="synth-vault",
                expected_repo_node_id=None,
            ),
            now=_T0,
            run_id="run_qualify_002",
        )

    with pytest.raises(StorageError, match="require_private"):
        qualify_private_vault_readonly(
            transport=transport,
            credential=cred,
            policy=RemoteVaultTargetPolicy(
                expected_owner="example-synth",
                expected_repo="synth-vault",
                expected_repo_node_id="node-vault-1",
                require_private=False,
            ),
            now=_T0,
            run_id="run_qualify_003",
        )

    with pytest.raises(StorageError, match="node_id mismatch"):
        qualify_private_vault_readonly(
            transport=transport,
            credential=cred,
            policy=RemoteVaultTargetPolicy(
                expected_owner="example-synth",
                expected_repo="synth-vault",
                expected_repo_node_id="node-wrong-999",
            ),
            now=_T0,
            run_id="run_qualify_004",
        )

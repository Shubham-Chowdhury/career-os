"""Regression tests Groups A-E for private vault bootstrap & execution boundary (`017-A`)."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping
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
from careeros.vault.bootstrap import (
    RemoteVaultTargetPolicy,
    bootstrap_local_vault,
    bootstrap_remote_vault_guarded,
    build_canonical_initial_bundle,
    verify_remote_vault_repository,
)
from careeros.vault.models import ALLOWED_VAULT_WRITE_PATHS, VAULT_SCHEMA_VERSION

_T0 = datetime(2026, 12, 26, 14, 0, tzinfo=UTC)
_BASE_SHA = "1" * 40
_TREE_SHA = "2" * 40
_NEW_TREE_SHA = "3" * 40
_NEW_COMMIT_SHA = "4" * 40
_SECRET_CANARY = "ghp_secret_vault_canary_do_not_leak_999"


class _MockRemoteVaultTransport:
    def __init__(
        self,
        *,
        owner: str = "example-synth",
        repo: str = "synth-vault",
        node_id: str = "R_vault_001",
        private: bool = True,
        visibility: str = "private",
        head_sha: str = _BASE_SHA,
        tree_entries: list[dict[str, str]] | None = None,
        truncated: bool = False,
        repo_status: int = 200,
        ref_status: int = 200,
        patch_status: int = 200,
        patch_error: Exception | None = None,
        commit_resp_sha: str = _NEW_COMMIT_SHA,
        drop_unrelated_on_write: bool = False,
    ) -> None:
        self._owner = owner
        self._repo = repo
        self._node_id = node_id
        self._private = private
        self._visibility = visibility
        self._head_sha = head_sha
        self._tree_entries = (
            list(tree_entries)
            if tree_entries is not None
            else [{"path": "README.md"}, {"path": "OWNER_INPUTS.md"}]
        )
        self._truncated = truncated
        self._repo_status = repo_status
        self._ref_status = ref_status
        self._patch_status = patch_status
        self._patch_error = patch_error
        self._commit_resp_sha = commit_resp_sha
        self._drop_unrelated = drop_unrelated_on_write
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
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"object": {"sha": self._head_sha}}).encode("utf-8"),
            )
        if method == "GET" and "/git/commits/" in url:
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"tree": {"sha": _TREE_SHA}}).encode("utf-8"),
            )
        if method == "GET" and "/git/trees/" in url:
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
                if self._drop_unrelated:
                    self._tree_entries = [{"path": p} for p in sorted(self._written_files)]
                else:
                    self._tree_entries = [
                        *self._tree_entries,
                        *[{"path": p} for p in sorted(self._written_files)],
                    ]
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

    # Safe repeat invocation returns already_initialized without mutating existing state.
    rep2 = bootstrap_local_vault(vault_dir, now=_T0, run_id="run_boot_002", allow_existing=True)
    assert rep2.status == "already_initialized"
    assert rep2.mutated is False
    assert rep2.manifest_digest == rep1.manifest_digest


def test_group_b_invalid_destinations_and_symlinks_rejected(tmp_path: Path) -> None:
    """Group B: existing vault, partial init, unexpected files, symlinks, malformed inputs."""
    with pytest.raises(KnowledgeValidationError):
        build_canonical_initial_bundle(now=datetime(2026, 12, 26, 14, 0), run_id="run_naive_01")
    with pytest.raises(KnowledgeValidationError):
        build_canonical_initial_bundle(now=_T0, run_id="bad_run")

    # Existing vault rejected when allow_existing=False.
    v1 = tmp_path / "existing"
    bootstrap_local_vault(v1, now=_T0, run_id="run_boot_010")
    with pytest.raises(StorageError):
        bootstrap_local_vault(v1, now=_T0, run_id="run_boot_011", allow_existing=False)

    # Partial initialization rejected.
    v2 = tmp_path / "partial"
    (v2 / "state").mkdir(parents=True)
    (v2 / "state" / "vault_manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(StorageError):
        bootstrap_local_vault(v2, now=_T0, run_id="run_boot_012")

    # Unexpected managed file rejected.
    v3 = tmp_path / "unexpected"
    (v3 / "state").mkdir(parents=True)
    (v3 / "state" / "rogue.json").write_text("{}", encoding="utf-8")
    with pytest.raises(StorageError):
        bootstrap_local_vault(v3, now=_T0, run_id="run_boot_013")

    # Symlink inside state directory rejected.
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    v4 = tmp_path / "symlink_file"
    (v4 / "state").mkdir(parents=True)
    (v4 / "state" / "knowledge_snapshot.json").symlink_to(outside)
    with pytest.raises(StorageError):
        bootstrap_local_vault(v4, now=_T0, run_id="run_boot_014")

    # Symlink root_dir rejected.
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(StorageError):
        bootstrap_local_vault(sym_root, now=_T0, run_id="run_boot_015")


def test_group_c_remote_storage_trust_boundary(tmp_path: Path) -> None:
    """Group C: identity, public target, stale rev, truncated tree, ambiguity, preservation."""
    del tmp_path
    policy = RemoteVaultTargetPolicy(
        expected_owner="example-synth",
        expected_repo="synth-vault",
        expected_repo_node_id="R_vault_001",
        require_private=True,
        require_exact_cas=False,
        for_production=False,
    )

    # Public target rejected fail-closed.
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(_MockRemoteVaultTransport(private=False, visibility="public")),
            policy=policy,
        )

    # Wrong immutable node_id rejected.
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(_MockRemoteVaultTransport(node_id="R_wrong_999")),
            policy=policy,
        )

    # Truncated tree response rejected.
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(_MockRemoteVaultTransport(truncated=True)),
            policy=policy,
        )

    # Missing repo / branch rejected.
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(_MockRemoteVaultTransport(repo_status=404)),
            policy=policy,
        )
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(_MockRemoteVaultTransport(ref_status=404)),
            policy=policy,
        )

    # Partial remote state rejected.
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(
                _MockRemoteVaultTransport(tree_entries=[{"path": "state/vault_manifest.json"}])
            ),
            policy=policy,
        )

    # Unexpected file in remote state/ rejected.
    with pytest.raises(StorageError):
        verify_remote_vault_repository(
            _make_client(_MockRemoteVaultTransport(tree_entries=[{"path": "state/extra.json"}])),
            policy=policy,
        )

    # Stale expected_base_commit_sha rejected.
    with pytest.raises(StaleRevisionError):
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport()),
            policy=policy,
            now=_T0,
            run_id="run_rem_001",
            expected_base_commit_sha="9" * 40,
        )

    # Non-advancing commit SHA rejected.
    with pytest.raises(StorageError):
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport(commit_resp_sha=_BASE_SHA)),
            policy=policy,
            now=_T0,
            run_id="run_rem_002",
            expected_base_commit_sha=_BASE_SHA,
        )

    # Dropped unrelated files detected by post-write tree verification.
    with pytest.raises(StorageError):
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport(drop_unrelated_on_write=True)),
            policy=policy,
            now=_T0,
            run_id="run_rem_003",
            expected_base_commit_sha=_BASE_SHA,
        )

    # Ambiguous PATCH error fails closed when HEAD did not advance.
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

    # Valid guarded remote bootstrap + safe repeat invocation.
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


def test_group_d_execution_safeguards_and_sanitization() -> None:
    """Group D: production lockout, exact-CAS lockout, and zero secret leaks."""
    # Production bootstrap disabled by default.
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

    # require_exact_cas=True blocks REST ref PATCH until GraphQL updateRefs is integrated.
    with pytest.raises(StorageError) as exc_cas:
        bootstrap_remote_vault_guarded(
            client=_make_client(_MockRemoteVaultTransport()),
            policy=RemoteVaultTargetPolicy(
                expected_owner="example-synth",
                expected_repo="synth-vault",
                for_production=False,
                require_exact_cas=True,
            ),
            now=_T0,
            run_id="run_safe_002",
            expected_base_commit_sha=_BASE_SHA,
        )
    assert _SECRET_CANARY not in str(exc_cas.value)


def test_group_e_private_workflow_template_privacy_and_isolation() -> None:
    """Group E: template is not an active public workflow, dispatch-only, pinned, minimal."""
    repo_root = Path(__file__).resolve().parents[1]
    public_workflows = {p.name for p in (repo_root / ".github" / "workflows").glob("*.yml")}
    assert "career-vault-bootstrap.yml" not in public_workflows
    assert "vault-bootstrap.yml" not in public_workflows

    tpl = (repo_root / "docs" / "templates" / "career-vault-bootstrap.yml").read_text(
        encoding="utf-8"
    )
    assert "workflow_dispatch:" in tpl
    assert "\n  schedule:" not in tpl
    assert "\n  push:" not in tpl
    assert "\n  pull_request:" not in tpl
    assert re.search(r'CAREEROS_APP_SHA:\s*"[0-9a-f]{40}"', tpl) is not None
    assert "contents: read" in tpl
    assert "contents: write" not in tpl
    assert "persist-credentials: false" in tpl
    assert "--require-hashes" in tpl
    assert "upload-artifact" not in tpl
    assert "actions/cache" not in tpl
    assert "ACTIONS_STEP_DEBUG" not in tpl
    assert 'PRODUCTION_PUBLISHING_ENABLED: "false"' in tpl

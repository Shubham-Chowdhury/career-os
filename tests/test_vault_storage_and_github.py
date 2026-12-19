"""Tests for Career Vault contracts, FileVaultStorage, and GitHubVaultStorage (Groups A-C, E)."""

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from careeros.collectors.models import GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse, RateLimitedGitHubClient
from careeros.errors import (
    GitHubCollectorError,
    GitHubPermissionError,
    KnowledgeValidationError,
    SchemaMigrationError,
    StaleRevisionError,
    StorageError,
)
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.vault import (
    VAULT_PATH_MANIFEST,
    FileVaultStorage,
    GitHubVaultStorage,
    InMemoryVaultStorage,
    VaultStateBundle,
    validate_vault_write_paths,
)

NOW = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)


def _b64_content(text: str) -> dict[str, Any]:
    raw = text.encode("utf-8")
    return {
        "type": "file",
        "encoding": "base64",
        "size": len(raw),
        "content": base64.b64encode(raw).decode("ascii"),
    }


def _ok(payload: Any) -> HttpResponse:
    return HttpResponse(status_code=200, body=json.dumps(payload).encode("utf-8"))


class _GitHubVaultMockTransport:
    """Deterministic mock transport supporting GET, POST, and PATCH for GitHub Git Data API."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[tuple[str, str, Any]] = []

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
        parsed_body = json.loads(body.decode("utf-8")) if body is not None else None
        self.calls.append((method, url, parsed_body))
        return self._handler(method, url, parsed_body)


def test_group_a_b_initial_state_persistence_digests_and_privacy(tmp_path: Path) -> None:
    """Groups A & B: Empty init, missing files, idempotency, revision, digests, and schema."""
    mem = InMemoryVaultStorage()
    with pytest.raises(StorageError, match="not initialized"):
        mem.load_bundle()

    file_store = FileVaultStorage(tmp_path / "vault")
    with pytest.raises(StorageError, match="not initialized"):
        file_store.load_bundle()

    # Commit initial empty bundle
    empty = VaultStateBundle.empty(now=NOW)
    h0 = file_store.commit_bundle(empty, expected_revision="0")
    assert h0.revision_id == "0"

    # Unchanged content is idempotent (no revision bump)
    h0_again = file_store.commit_bundle(empty, expected_revision="0")
    assert h0_again.revision_id == "0"

    # Valid update increments revision
    snap = build_synthetic_demo_snapshot()
    updated = empty.model_copy(update={"knowledge": snap}).with_updated_manifest(
        revision=0, updated_at=NOW
    )
    h1 = file_store.commit_bundle(updated, expected_revision="0")
    assert h1.revision_id == "1"

    loaded, loaded_handle = file_store.load_bundle()
    assert loaded_handle.revision_id == "1"
    assert loaded.knowledge.compute_digest() == snap.compute_digest()

    # Missing file detected
    (tmp_path / "vault" / "state" / "execution_state.json").unlink()
    with pytest.raises(StorageError, match="missing required file"):
        file_store.load_bundle()

    # Tamper manifest mismatch by modifying knowledge without updating manifest
    mem_corrupt = InMemoryVaultStorage(updated)
    assert mem_corrupt._files is not None
    mem_corrupt._files["state/repository_sync_state.json"] = (
        '{"schema_version":"1.0.0","entries":[]}'
    )
    mem_corrupt._files["state/knowledge_snapshot.json"] = "{}"
    with pytest.raises(KnowledgeValidationError):
        mem_corrupt.load_bundle()

    # Unsupported schema rejected
    mem_schema = InMemoryVaultStorage(updated)
    assert mem_schema._files is not None
    mem_schema._files[VAULT_PATH_MANIFEST] = json.dumps(
        {
            "schema_version": "9.9.9",
            "revision": 1,
            "file_digests": {},
            "updated_at": NOW.isoformat(),
        }
    )
    with pytest.raises(SchemaMigrationError):
        mem_schema.load_bundle()

    # Serialization privacy canary rejected cleanly without leaking
    canary = "CANARY_VAULT_SECRET_123"
    bad_bundle = updated.model_copy(update={"knowledge": canary})
    with pytest.raises(KnowledgeValidationError) as exc_info:
        mem.commit_bundle(bad_bundle, expected_revision="0")
    assert canary not in str(exc_info.value)


def test_group_c_e_unapproved_write_paths_and_inmemory_concurrency() -> None:
    """Groups C & E: Stale revision, unapproved write paths, and failed commit preservation."""
    for bad_path in (".github/workflows/ci.yml", "certificates/raw/cert.pdf", "secrets.json"):
        with pytest.raises(StorageError, match="Unapproved vault write path"):
            validate_vault_write_paths({bad_path})

    empty = VaultStateBundle.empty(now=NOW)
    mem = InMemoryVaultStorage(empty)
    snap = build_synthetic_demo_snapshot()
    b1 = empty.model_copy(update={"knowledge": snap}).with_updated_manifest(
        revision=0, updated_at=NOW
    )
    h1 = mem.commit_bundle(b1, expected_revision="0")
    assert h1.revision_id == "1"

    # Stale writer rejected and prior state remains intact
    with pytest.raises(StaleRevisionError):
        mem.commit_bundle(b1, expected_revision="0")
    still_ok, still_handle = mem.load_bundle()
    assert still_handle.revision_id == "1"
    assert still_ok.knowledge.compute_digest() == snap.compute_digest()


def test_github_vault_storage_atomic_commit_conflict_and_ambiguous_recovery() -> None:
    """Group C & Sec 11: GitHub Git Data API single commit, force=False, 422, and ref re-read."""
    empty = VaultStateBundle.empty(now=NOW)
    files = empty.all_files()
    sha_0 = "0" * 40
    sha_1 = "1" * 40
    tree_0 = "a" * 40
    tree_1 = "b" * 40
    base = "https://api.github.com/repos/Shubham-Chowdhury/career-vault"

    state = {"head": sha_0, "patch_mode": "ok"}

    def handler(method: str, url: str, body: Any) -> HttpResponse:
        if method == "GET" and url == f"{base}/git/ref/heads/main":
            return _ok({"object": {"sha": state["head"]}})
        if method == "GET" and "/contents/" in url:
            rel = url.split("/contents/")[1].split("?")[0]
            return _ok(_b64_content(files[rel]))
        if method == "GET" and url == f"{base}/git/commits/{sha_0}":
            return _ok({"tree": {"sha": tree_0}})
        if method == "POST" and url == f"{base}/git/trees":
            assert body["base_tree"] == tree_0
            assert len(body["tree"]) == 6
            return _ok({"sha": tree_1})
        if method == "POST" and url == f"{base}/git/commits":
            assert body["parents"] == [sha_0]
            assert body["tree"] == tree_1
            return _ok({"sha": sha_1})
        if method == "PATCH" and url == f"{base}/git/refs/heads/main":
            assert body["force"] is False
            if state["patch_mode"] == "conflict":
                return HttpResponse(
                    status_code=422,
                    body=b'{"message":"Update is not a fast forward"}',
                )
            if state["patch_mode"] == "ambiguous_landed":
                state["head"] = sha_1
                raise GitHubCollectorError("timeout after commit landed")
            state["head"] = sha_1
            return _ok({"object": {"sha": sha_1}})
        return HttpResponse(status_code=404, body=b"{}")

    transport = _GitHubVaultMockTransport(handler)
    client = RateLimitedGitHubClient(
        transport=transport,
        credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
        max_retries=0,
        sleeper=lambda _: None,
    )
    vault = GitHubVaultStorage(
        client=client,
        owner="Shubham-Chowdhury",
        repo="career-vault",
        branch="main",
    )

    loaded, handle = vault.load_bundle()
    assert handle.revision_id == sha_0

    snap = build_synthetic_demo_snapshot()
    updated = loaded.model_copy(update={"knowledge": snap}).with_updated_manifest(
        revision=0, updated_at=NOW
    )

    # 422 non-fast-forward conflict raises StaleRevisionError
    state["patch_mode"] = "conflict"
    with pytest.raises(StaleRevisionError):
        vault.commit_bundle(updated, expected_revision=sha_0)

    # Ambiguous network timeout where ref actually landed succeeds via re-read
    state["patch_mode"] = "ambiguous_landed"
    h_landed = vault.commit_bundle(updated, expected_revision=sha_0)
    assert h_landed.revision_id == sha_1

    # Missing branch vs 403 forbidden distinction
    def forbidden_handler(method: str, url: str, body: Any) -> HttpResponse:
        return HttpResponse(status_code=403, body=b'{"message":"Forbidden"}')

    c_forb = RateLimitedGitHubClient(
        transport=_GitHubVaultMockTransport(forbidden_handler),
        credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
        max_retries=0,
    )
    v_forb = GitHubVaultStorage(client=c_forb, owner="Shubham-Chowdhury", repo="career-vault")
    with pytest.raises(GitHubPermissionError):
        v_forb.load_bundle()

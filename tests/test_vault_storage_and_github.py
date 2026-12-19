"""Tests for Career Vault contracts, FileVaultStorage, and GitHubVaultStorage."""

import base64
import json
import os
from collections.abc import Callable, Mapping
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
    VaultUninitializedError,
)
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.vault import (
    VAULT_PATH_KNOWLEDGE,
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

    def __init__(self, handler: Callable[[str, str, Any], HttpResponse]) -> None:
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


def test_group_a_initial_state_and_missing_file_distinction(tmp_path: Path) -> None:
    """Group A & F-023: Uninitialized vs missing required file in existing vault."""
    mem = InMemoryVaultStorage()
    with pytest.raises(VaultUninitializedError):
        mem.load_bundle()

    file_store = FileVaultStorage(tmp_path / "vault")
    with pytest.raises(VaultUninitializedError):
        file_store.load_bundle()

    empty = VaultStateBundle.empty(now=NOW)
    h0 = file_store.commit_bundle(empty, expected_revision="0")
    assert h0.revision_id == "0"
    assert file_store.commit_bundle(empty, expected_revision="0").revision_id == "0"

    snap = build_synthetic_demo_snapshot()
    updated = VaultStateBundle.build_validated(
        knowledge=snap,
        sync_state=empty.sync_state,
        continuation=None,
        checkpoint=empty.checkpoint,
        execution_state=empty.execution_state,
        revision=0,
        updated_at=NOW,
    )
    h1 = file_store.commit_bundle(updated, expected_revision="0")
    assert h1.revision_id == "1"

    loaded, loaded_handle = file_store.load_bundle()
    assert loaded_handle.revision_id == "1"
    assert loaded.knowledge.compute_digest() == snap.compute_digest()

    # Missing file from an existing vault raises StorageError (NOT VaultUninitializedError)
    (tmp_path / "vault" / "state" / "execution_state.json").unlink()
    with pytest.raises(StorageError) as exc_info:
        file_store.load_bundle()
    assert not isinstance(exc_info.value, VaultUninitializedError)


def test_group_b_fix004_manifest_integrity_migration_and_malformed_json() -> None:
    """FIX-004 & F-021: Separate manifest digest mismatch, missing schema, unsupported, bad JSON."""
    empty = VaultStateBundle.empty(now=NOW)
    snap = build_synthetic_demo_snapshot()
    updated = VaultStateBundle.build_validated(
        knowledge=snap,
        sync_state=empty.sync_state,
        continuation=None,
        checkpoint=empty.checkpoint,
        execution_state=empty.execution_state,
        revision=1,
        updated_at=NOW,
    )

    # A. Schema-valid modified knowledge snapshot without updating manifest -> digest mismatch
    mem_digest = InMemoryVaultStorage(updated)
    assert mem_digest._files is not None
    mem_digest._files[VAULT_PATH_KNOWLEDGE] = empty.knowledge.canonical_json()
    with pytest.raises(KnowledgeValidationError, match="digest"):
        mem_digest.load_bundle()

    # B. Missing schema_version -> SchemaMigrationError
    mem_missing_ver = InMemoryVaultStorage(updated)
    assert mem_missing_ver._files is not None
    mem_missing_ver._files[VAULT_PATH_KNOWLEDGE] = "{}"
    with pytest.raises(SchemaMigrationError):
        mem_missing_ver.load_bundle()

    # C. Unsupported schema version -> SchemaMigrationError (without echoing untrusted version)
    mem_unsupported = InMemoryVaultStorage(updated)
    assert mem_unsupported._files is not None
    mem_unsupported._files[VAULT_PATH_MANIFEST] = json.dumps(
        {
            "schema_version": "UNTRUSTED_VER_99",
            "revision": 1,
            "file_digests": {},
            "updated_at": NOW.isoformat(),
        }
    )
    with pytest.raises(SchemaMigrationError) as mig_exc:
        mem_unsupported.load_bundle()
    assert "UNTRUSTED_VER_99" not in str(mig_exc.value)

    # D. Malformed JSON -> KnowledgeValidationError
    mem_bad_json = InMemoryVaultStorage(updated)
    assert mem_bad_json._files is not None
    mem_bad_json._files[VAULT_PATH_KNOWLEDGE] = "{not-json"
    with pytest.raises(KnowledgeValidationError, match="Corrupt JSON"):
        mem_bad_json.load_bundle()

    # Serialization privacy canary rejected cleanly without leaking
    canary = "CANARY_VAULT_SECRET_123"
    bad_bundle = updated.model_copy(update={"knowledge": canary})
    with pytest.raises(KnowledgeValidationError) as exc_info:
        InMemoryVaultStorage().commit_bundle(bad_bundle, expected_revision="0")
    assert canary not in str(exc_info.value)


def test_group_c_f025_unapproved_paths_concurrency_and_file_crash_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-025 & Groups C/E: Stale revision, unapproved paths, and FileVaultStorage crash safety."""
    for bad_path in (".github/workflows/ci.yml", "certificates/raw/cert.pdf", "secrets.json"):
        with pytest.raises(StorageError, match="Unapproved vault write path"):
            validate_vault_write_paths({bad_path})

    empty = VaultStateBundle.empty(now=NOW)
    mem = InMemoryVaultStorage(empty)
    snap = build_synthetic_demo_snapshot()
    b1 = empty.model_copy(update={"knowledge": snap}).with_updated_manifest(
        revision=0, updated_at=NOW
    )
    assert mem.commit_bundle(b1, expected_revision="0").revision_id == "1"

    with pytest.raises(StaleRevisionError):
        mem.commit_bundle(b1, expected_revision="0")
    still_ok, still_handle = mem.load_bundle()
    assert still_handle.revision_id == "1"
    assert still_ok.knowledge.compute_digest() == snap.compute_digest()

    # FileVaultStorage failed write leaves previous valid manifest recoverable or fails safely
    fstore = FileVaultStorage(tmp_path / "fcrash")
    fstore.commit_bundle(empty, expected_revision="0")
    orig_replace = os.replace

    def _fail_on_manifest(src: object, dst: object) -> None:
        if str(dst).endswith("vault_manifest.json"):
            raise OSError("simulated crash before manifest")
        orig_replace(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", _fail_on_manifest)
    with pytest.raises(StorageError):
        fstore.commit_bundle(b1, expected_revision="0")


def test_github_vault_init_atomic_commit_conflict_and_no_blind_write_retry() -> None:
    """F-024 & F-026: GitHub vault init, single commit, 422, 500 non-retry, and ref re-read."""
    empty = VaultStateBundle.empty(now=NOW)
    files = empty.all_files()
    sha_base = "9" * 40
    sha_0 = "0" * 40
    sha_1 = "1" * 40
    tree_base = "c" * 40
    tree_0 = "a" * 40
    tree_1 = "b" * 40
    base = "https://api.github.com/repos/Shubham-Chowdhury/career-vault"

    state: dict[str, Any] = {
        "head": sha_base,
        "initialized": False,
        "patch_mode": "ok",
        "post_500": False,
    }

    def handler(method: str, url: str, body: Any) -> HttpResponse:
        if method == "GET" and url == f"{base}/git/ref/heads/main":
            return _ok({"object": {"sha": state["head"]}})
        if method == "GET" and url == f"{base}/git/commits/{sha_base}":
            return _ok({"tree": {"sha": tree_base}})
        if method == "GET" and url == f"{base}/git/trees/{tree_base}?recursive=1":
            return _ok({"tree": [{"path": "README.md"}]})
        if method == "GET" and url == f"{base}/git/commits/{sha_0}":
            return _ok({"tree": {"sha": tree_0}})
        if method == "GET" and url == f"{base}/git/trees/{tree_0}?recursive=1":
            return _ok({"tree": [{"path": p} for p in sorted(files)]})
        if method == "GET" and "/contents/" in url:
            rel = url.split("/contents/")[1].split("?")[0]
            return _ok(_b64_content(files[rel]))
        if method == "POST" and url == f"{base}/git/trees":
            if state["post_500"]:
                return HttpResponse(status_code=500, body=b'{"message":"Server Error"}')
            assert len(body["tree"]) == 6
            return _ok({"sha": tree_1 if state["initialized"] else tree_0})
        if method == "POST" and url == f"{base}/git/commits":
            return _ok({"sha": sha_1 if state["initialized"] else sha_0})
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
            state["head"] = sha_1 if state["initialized"] else sha_0
            state["initialized"] = True
            return _ok({"object": {"sha": state["head"]}})
        return HttpResponse(status_code=404, body=b"{}")

    transport = _GitHubVaultMockTransport(handler)
    client = RateLimitedGitHubClient(
        transport=transport,
        credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
        max_retries=2,
        sleeper=lambda _: None,
    )
    vault = GitHubVaultStorage(
        client=client,
        owner="Shubham-Chowdhury",
        repo="career-vault",
        branch="main",
    )

    # Prepared empty branch raises VaultUninitializedError on load_bundle
    with pytest.raises(VaultUninitializedError):
        vault.load_bundle()

    # F-024: Initialize empty prepared branch in one atomic commit
    h_init = vault.initialize_empty_vault(empty, expected_base_commit_sha=sha_base)
    assert h_init.revision_id == sha_0

    # Cannot re-initialize existing vault
    with pytest.raises(StorageError, match="already exist"):
        vault.initialize_empty_vault(empty, expected_base_commit_sha=sha_0)

    loaded, handle = vault.load_bundle()
    assert handle.revision_id == sha_0

    snap = build_synthetic_demo_snapshot()
    updated = loaded.model_copy(update={"knowledge": snap}).with_updated_manifest(
        revision=0, updated_at=NOW
    )

    # F-026: POST 500 is NOT retried blindly even when max_retries=2
    state["post_500"] = True
    calls_before = len(transport.calls)
    with pytest.raises(GitHubCollectorError):
        vault.commit_bundle(updated, expected_revision=sha_0)
    post_calls = [c for c in transport.calls[calls_before:] if c[0] == "POST"]
    assert len(post_calls) == 1
    state["post_500"] = False

    # 422 non-fast-forward conflict raises StaleRevisionError
    state["patch_mode"] = "conflict"
    with pytest.raises(StaleRevisionError):
        vault.commit_bundle(updated, expected_revision=sha_0)

    # Ambiguous network timeout where ref actually landed succeeds via re-read
    state["patch_mode"] = "ambiguous_landed"
    h_landed = vault.commit_bundle(updated, expected_revision=sha_0)
    assert h_landed.revision_id == sha_1

    # Repo/branch 404 raises StorageError (NOT VaultUninitializedError), 403 -> PermissionError
    c_404 = RateLimitedGitHubClient(
        transport=_GitHubVaultMockTransport(
            lambda m, u, b: HttpResponse(status_code=404, body=b"{}")
        ),
        credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
        max_retries=0,
    )
    v_404 = GitHubVaultStorage(client=c_404, owner="Shubham-Chowdhury", repo="missing-vault")
    with pytest.raises(StorageError) as exc_404:
        v_404.load_bundle()
    assert not isinstance(exc_404.value, VaultUninitializedError)

    c_403 = RateLimitedGitHubClient(
        transport=_GitHubVaultMockTransport(
            lambda m, u, b: HttpResponse(status_code=403, body=b"{}")
        ),
        credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
        max_retries=0,
    )
    v_403 = GitHubVaultStorage(client=c_403, owner="Shubham-Chowdhury", repo="career-vault")
    with pytest.raises(GitHubPermissionError):
        v_403.load_bundle()


def test_f034_github_vault_error_and_bundle_size_boundaries() -> None:
    """F-034: Malformed tree/commit responses, ambiguous non-landed ref, and max_bundle_bytes."""
    from careeros.errors import GitHubResponseError

    empty = VaultStateBundle.empty(now=NOW)
    sha_0 = "0" * 40
    tree_0 = "a" * 40
    base = "https://api.github.com/repos/Shubham-Chowdhury/career-vault"

    # Oversized bundle rejected before POST /git/trees
    c_tiny = RateLimitedGitHubClient(
        transport=_GitHubVaultMockTransport(
            lambda m, u, b: (
                _ok({"object": {"sha": sha_0}})
                if u.endswith("/git/ref/heads/main")
                else _ok({"tree": {"sha": tree_0}})
                if f"/git/commits/{sha_0}" in u
                else _ok({"tree": [{"path": p} for p in empty.all_files()]})
                if f"/git/trees/{tree_0}" in u
                else _ok(_b64_content(empty.all_files()[u.split("/contents/")[1].split("?")[0]]))
            )
        ),
        credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
        max_retries=0,
    )
    v_tiny = GitHubVaultStorage(
        client=c_tiny,
        owner="Shubham-Chowdhury",
        repo="career-vault",
        max_bundle_bytes=4096,
    )
    big_bundle = VaultStateBundle.build_validated(
        knowledge=build_synthetic_demo_snapshot(),
        sync_state=empty.sync_state,
        continuation=None,
        checkpoint=empty.checkpoint,
        execution_state=empty.execution_state,
        revision=0,
        updated_at=NOW,
    )
    with pytest.raises(StorageError, match="max_bundle_bytes"):
        v_tiny.commit_bundle(big_bundle, expected_revision=sha_0)

    # Malformed git ref payload rejected
    c_bad_ref = RateLimitedGitHubClient(
        transport=_GitHubVaultMockTransport(lambda m, u, b: _ok({"object": {}})),
        credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
        max_retries=0,
    )
    with pytest.raises(GitHubResponseError):
        GitHubVaultStorage(client=c_bad_ref, owner="Shubham-Chowdhury", repo="v").load_bundle()

    # Ambiguous PATCH failure where authoritative ref did NOT land -> StaleRevisionError
    def _ambiguous_not_landed(method: str, url: str, body: Any) -> HttpResponse:
        if method == "GET" and url == f"{base}/git/ref/heads/main":
            return _ok({"object": {"sha": sha_0}})
        if method == "GET" and url == f"{base}/git/commits/{sha_0}":
            return _ok({"tree": {"sha": tree_0}})
        if method == "GET" and url == f"{base}/git/trees/{tree_0}?recursive=1":
            return _ok({"tree": [{"path": p} for p in empty.all_files()]})
        if method == "GET" and "/contents/" in url:
            rel = url.split("/contents/")[1].split("?")[0]
            return _ok(_b64_content(empty.all_files()[rel]))
        if method == "POST" and url == f"{base}/git/trees":
            return _ok({"sha": "b" * 40})
        if method == "POST" and url == f"{base}/git/commits":
            return _ok({"sha": "1" * 40})
        if method == "PATCH":
            raise GitHubCollectorError("network timeout before ref update")
        return HttpResponse(status_code=404, body=b"{}")

    c_amb = RateLimitedGitHubClient(
        transport=_GitHubVaultMockTransport(_ambiguous_not_landed),
        credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
        max_retries=0,
    )
    v_amb = GitHubVaultStorage(client=c_amb, owner="Shubham-Chowdhury", repo="career-vault")
    updated = VaultStateBundle.build_validated(
        knowledge=build_synthetic_demo_snapshot(),
        sync_state=empty.sync_state,
        continuation=None,
        checkpoint=empty.checkpoint,
        execution_state=empty.execution_state,
        revision=0,
        updated_at=NOW,
    )
    with pytest.raises(StaleRevisionError, match="did not land"):
        v_amb.commit_bundle(updated, expected_revision=sha_0)


def test_schema_v1_legacy_bundle_compatibility_and_github_vault_edge_cases() -> None:
    """Sec 11 & F-034: Legacy 1.0.0 bundle compatibility and GitHubVaultStorage error branches."""
    from careeros.errors import GitHubResponseError

    # Legacy 1.0.0 bundle without new optional RepositoryRecord/EvidenceRecord fields loads cleanly
    empty = VaultStateBundle.empty(now=NOW)
    legacy_snap = build_synthetic_demo_snapshot().model_dump(mode="json")
    for repo_d in legacy_snap["repositories"]:
        repo_d.pop("availability_status", None)
    for ev_d in legacy_snap["evidence"]:
        for opt_k in (
            "source_commit_sha",
            "source_file_digest",
            "source_path",
            "analysis_policy_digest",
            "release_tag",
            "manifest_facts",
            "retrieval_required",
            "is_current",
            "superseded_by",
        ):
            ev_d.pop(opt_k, None)
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    legacy_bundle = VaultStateBundle.build_validated(
        knowledge=KnowledgeSnapshot.model_validate(legacy_snap),
        sync_state=empty.sync_state,
        continuation=None,
        checkpoint=empty.checkpoint,
        execution_state=empty.execution_state,
        revision=1,
        updated_at=NOW,
    )
    mem_legacy = InMemoryVaultStorage(legacy_bundle)
    loaded_legacy, _ = mem_legacy.load_bundle()
    assert loaded_legacy.knowledge.repositories[0].availability_status == "observed"
    assert loaded_legacy.knowledge.evidence[0].is_current is True

    # GitHubVaultStorage partial state (only 1 of 6 files) raises StorageError, not uninitialized
    sha_0 = "0" * 40
    tree_0 = "a" * 40
    base = "https://api.github.com/repos/Shubham-Chowdhury/career-vault"

    def _partial_handler(method: str, url: str, body: Any) -> HttpResponse:
        if method == "GET" and url == f"{base}/git/ref/heads/main":
            return _ok({"object": {"sha": sha_0}})
        if method == "GET" and url == f"{base}/git/commits/{sha_0}":
            return _ok({"tree": {"sha": tree_0}})
        if method == "GET" and url == f"{base}/git/trees/{tree_0}?recursive=1":
            return _ok({"tree": [{"path": VAULT_PATH_MANIFEST}]})
        return HttpResponse(status_code=404, body=b"{}")

    v_partial = GitHubVaultStorage(
        client=RateLimitedGitHubClient(
            transport=_GitHubVaultMockTransport(_partial_handler),
            credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
            max_retries=0,
        ),
        owner="Shubham-Chowdhury",
        repo="career-vault",
    )
    with pytest.raises(StorageError) as exc_partial:
        v_partial.load_bundle()
    assert not isinstance(exc_partial.value, VaultUninitializedError)

    # Malformed POST /git/trees response (missing sha) raises GitHubResponseError
    def _bad_tree_post(method: str, url: str, body: Any) -> HttpResponse:
        if method == "GET" and url == f"{base}/git/ref/heads/main":
            return _ok({"object": {"sha": sha_0}})
        if method == "GET" and url == f"{base}/git/commits/{sha_0}":
            return _ok({"tree": {"sha": tree_0}})
        if method == "GET" and url == f"{base}/git/trees/{tree_0}?recursive=1":
            return _ok({"tree": [{"path": "README.md"}]})
        if method == "POST" and url == f"{base}/git/trees":
            return _ok({})
        return HttpResponse(status_code=404, body=b"{}")

    v_bad_post = GitHubVaultStorage(
        client=RateLimitedGitHubClient(
            transport=_GitHubVaultMockTransport(_bad_tree_post),
            credential=GitHubTokenCredential("ghs_vault_test", scheme=TokenScheme.GITHUB_APP),
            max_retries=0,
        ),
        owner="Shubham-Chowdhury",
        repo="career-vault",
    )
    with pytest.raises(GitHubResponseError, match="Git tree creation"):
        v_bad_post.initialize_empty_vault(empty, expected_base_commit_sha=sha_0)

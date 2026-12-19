"""GitHub-backed atomic single-commit VaultStorage adapter (`MOD-03`)."""

import base64
import binascii
import urllib.parse
from typing import Any

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.collectors.transport import DEFAULT_GITHUB_API_HOST, RateLimitedGitHubClient
from careeros.errors import (
    GitHubCollectorError,
    GitHubNotFoundError,
    GitHubResponseError,
    KnowledgeValidationError,
    StaleRevisionError,
    StorageError,
    VaultUninitializedError,
)
from careeros.vault.models import ALLOWED_VAULT_WRITE_PATHS, VaultRevisionHandle, VaultStateBundle
from careeros.vault.store import (
    _manifest_digest,
    decode_bundle_from_files,
    validate_vault_write_paths,
)

DEFAULT_MAX_VAULT_BUNDLE_BYTES = 2_097_152


class GitHubVaultStorage:
    """Atomic single-commit GitHub Git Data API adapter for private `career-vault`."""

    def __init__(
        self,
        *,
        client: RateLimitedGitHubClient,
        owner: str,
        repo: str,
        branch: str = "main",
        api_host: str = DEFAULT_GITHUB_API_HOST,
        max_bundle_bytes: int = DEFAULT_MAX_VAULT_BUNDLE_BYTES,
    ) -> None:
        if not owner.strip() or not repo.strip() or not branch.strip():
            raise StorageError("GitHubVaultStorage requires non-empty owner, repo, and branch.")
        if max_bundle_bytes < 4096:
            raise StorageError("max_bundle_bytes must be >= 4096.")
        self._client = client
        self._owner = owner.strip()
        self._repo = repo.strip()
        self._branch = branch.strip()
        self._api_host = api_host
        self._max_bundle_bytes = max_bundle_bytes

    def _api_url(self, path: str, query: dict[str, str] | None = None) -> str:
        base = f"https://{self._api_host}{path}"
        if query:
            return f"{base}?{urllib.parse.urlencode(query)}"
        return base

    def _repo_prefix(self) -> str:
        owner_q = urllib.parse.quote(self._owner, safe="")
        repo_q = urllib.parse.quote(self._repo, safe="")
        return f"/repos/{owner_q}/{repo_q}"

    def _read_head_commit_sha(self) -> str:
        branch_q = urllib.parse.quote(self._branch, safe="/")
        url = self._api_url(f"{self._repo_prefix()}/git/ref/heads/{branch_q}")
        try:
            payload, _ = self._client.get_json(url)
        except GitHubNotFoundError as exc:
            raise StorageError("Vault branch or repository not found.") from exc
        if not isinstance(payload, dict):
            raise GitHubResponseError("Expected JSON object from git ref endpoint.")
        obj = payload.get("object")
        sha = obj.get("sha") if isinstance(obj, dict) else None
        if not isinstance(sha, str) or not sha:
            raise GitHubResponseError("Git ref payload missing commit SHA.")
        return sha

    def _read_commit_tree_info(self, commit_sha: str) -> tuple[str, set[str]]:
        prefix = self._repo_prefix()
        commit_obj, _ = self._client.get_json(
            self._api_url(f"{prefix}/git/commits/{urllib.parse.quote(commit_sha, safe='')}")
        )
        base_tree = (
            commit_obj.get("tree", {}).get("sha")
            if isinstance(commit_obj, dict) and isinstance(commit_obj.get("tree"), dict)
            else None
        )
        if not isinstance(base_tree, str) or not base_tree:
            raise GitHubResponseError("Git commit payload missing base tree SHA.")
        tree_obj, _ = self._client.get_json(
            self._api_url(
                f"{prefix}/git/trees/{urllib.parse.quote(base_tree, safe='')}",
                {"recursive": "1"},
            )
        )
        if not isinstance(tree_obj, dict) or not isinstance(tree_obj.get("tree"), list):
            raise GitHubResponseError("Git tree payload missing 'tree' list.")
        paths = {
            item["path"]
            for item in tree_obj["tree"]
            if isinstance(item, dict) and isinstance(item.get("path"), str)
        }
        return base_tree, paths

    def _read_file_at_ref(self, rel_path: str, ref_sha: str) -> str:
        path_q = urllib.parse.quote(rel_path, safe="/")
        url = self._api_url(f"{self._repo_prefix()}/contents/{path_q}", {"ref": ref_sha})
        resp = self._client.get_optional_file_json(url)
        if resp is None:
            raise StorageError(f"Vault bundle missing required file: '{rel_path}'.")
        payload, _ = resp
        if not isinstance(payload, dict) or payload.get("encoding") != "base64":
            raise GitHubResponseError(f"Invalid content payload for vault file '{rel_path}'.")
        b64_text = payload.get("content")
        if not isinstance(b64_text, str):
            raise GitHubResponseError(f"Missing base64 content for vault file '{rel_path}'.")
        try:
            raw = base64.b64decode("".join(b64_text.split()), validate=True)
            return raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
            raise KnowledgeValidationError(f"Corrupt encoding in vault file '{rel_path}'.") from exc

    def _write_single_commit(
        self,
        *,
        committed: VaultStateBundle,
        parent_sha: str,
        base_tree: str,
        commit_message: str,
    ) -> VaultRevisionHandle:
        files_to_write = committed.all_files()
        validate_vault_write_paths(set(files_to_write))
        total_bytes = sum(len(content.encode("utf-8")) for content in files_to_write.values())
        if total_bytes > self._max_bundle_bytes:
            raise StorageError("Vault state bundle exceeds configured max_bundle_bytes.")

        prefix = self._repo_prefix()
        tree_entries: list[dict[str, Any]] = [
            {"path": path, "mode": "100644", "type": "blob", "content": content}
            for path, content in sorted(files_to_write.items())
        ]
        new_tree, _ = self._client.post_json(
            self._api_url(f"{prefix}/git/trees"),
            {"base_tree": base_tree, "tree": tree_entries},
        )
        new_tree_sha = new_tree.get("sha") if isinstance(new_tree, dict) else None
        if not isinstance(new_tree_sha, str) or not new_tree_sha:
            raise GitHubResponseError("Git tree creation did not return SHA.")

        new_commit, _ = self._client.post_json(
            self._api_url(f"{prefix}/git/commits"),
            {
                "message": commit_message,
                "tree": new_tree_sha,
                "parents": [parent_sha],
            },
        )
        new_commit_sha = new_commit.get("sha") if isinstance(new_commit, dict) else None
        if not isinstance(new_commit_sha, str) or not new_commit_sha:
            raise GitHubResponseError("Git commit creation did not return SHA.")

        branch_q = urllib.parse.quote(self._branch, safe="/")
        ref_url = self._api_url(f"{prefix}/git/refs/heads/{branch_q}")
        manifest_dig = _manifest_digest(committed.manifest)
        try:
            status, _, _ = self._client.patch_json(
                ref_url,
                {"sha": new_commit_sha, "force": False},
            )
        except GitHubCollectorError as exc:
            authoritative_sha = self._read_head_commit_sha()
            if authoritative_sha == new_commit_sha:
                return VaultRevisionHandle(
                    revision_id=new_commit_sha,
                    manifest_digest=manifest_dig,
                )
            raise StaleRevisionError(
                "Vault reference update failed ambiguously and did not land."
            ) from exc

        if status in (409, 422):
            raise StaleRevisionError(
                f"Concurrent vault write conflict on ref '{self._branch}' (HTTP {status})."
            )

        return VaultRevisionHandle(
            revision_id=new_commit_sha,
            manifest_digest=manifest_dig,
        )

    def load_bundle(self) -> tuple[VaultStateBundle, VaultRevisionHandle]:
        """Load and validate all canonical state files from one immutable vault commit SHA."""
        commit_sha = self._read_head_commit_sha()
        _, tree_paths = self._read_commit_tree_info(commit_sha)
        present_state = ALLOWED_VAULT_WRITE_PATHS & tree_paths
        if not present_state:
            raise VaultUninitializedError("Prepared vault branch has no CareerOS state files.")
        if present_state != ALLOWED_VAULT_WRITE_PATHS:
            missing = sorted(ALLOWED_VAULT_WRITE_PATHS - present_state)
            raise StorageError(f"Vault bundle missing required file: '{missing[0]}'.")

        raw_files: dict[str, str] = {}
        for rel_path in sorted(ALLOWED_VAULT_WRITE_PATHS):
            raw_files[rel_path] = self._read_file_at_ref(rel_path, commit_sha)
        bundle = decode_bundle_from_files(raw_files)
        return bundle, VaultRevisionHandle(
            revision_id=commit_sha,
            manifest_digest=_manifest_digest(bundle.manifest),
        )

    def initialize_empty_vault(
        self,
        bundle: VaultStateBundle,
        *,
        expected_base_commit_sha: str,
        commit_message: str = "chore(vault): initialize state",
    ) -> VaultRevisionHandle:
        """Initialize an empty prepared vault branch in a single atomic Git commit."""
        try:
            validated = VaultStateBundle.model_validate(
                bundle.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Invalid vault bundle provided to initialize.") from exc

        head_sha = self._read_head_commit_sha()
        if head_sha != expected_base_commit_sha:
            raise StaleRevisionError(
                f"Initialization base conflict: expected '{expected_base_commit_sha}', "
                f"found '{head_sha}'."
            )
        base_tree, tree_paths = self._read_commit_tree_info(expected_base_commit_sha)
        if ALLOWED_VAULT_WRITE_PATHS & tree_paths:
            raise StorageError("Cannot initialize vault: CareerOS state files already exist.")

        committed = validated.with_updated_manifest(
            revision=0,
            updated_at=validated.manifest.updated_at,
        )
        return self._write_single_commit(
            committed=committed,
            parent_sha=expected_base_commit_sha,
            base_tree=base_tree,
            commit_message=commit_message,
        )

    def commit_bundle(
        self,
        bundle: VaultStateBundle,
        *,
        expected_revision: str,
        commit_message: str = "chore(vault): atomic state update",
    ) -> VaultRevisionHandle:
        """Atomically commit all state files in a single Git commit with fast-forward check."""
        try:
            validated = VaultStateBundle.model_validate(
                bundle.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Invalid vault bundle provided to commit.") from exc

        current_bundle, current_handle = self.load_bundle()
        if current_handle.revision_id != expected_revision:
            raise StaleRevisionError(
                f"Revision conflict: expected '{expected_revision}', "
                f"found '{current_handle.revision_id}'."
            )
        if validated.canonical_data_files() == current_bundle.canonical_data_files():
            return current_handle

        base_tree, _ = self._read_commit_tree_info(expected_revision)
        committed = validated.with_updated_manifest(
            revision=current_bundle.manifest.revision + 1,
            updated_at=validated.manifest.updated_at,
        )
        return self._write_single_commit(
            committed=committed,
            parent_sha=expected_revision,
            base_tree=base_tree,
            commit_message=commit_message,
        )

"""GitHub-backed atomic single-commit VaultStorage adapter (`MOD-03`, `017-B`)."""

from __future__ import annotations

import base64
import binascii
import urllib.parse
from typing import Final

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.collectors.transport import DEFAULT_GITHUB_API_HOST, RateLimitedGitHubClient
from careeros.errors import (
    GitHubCollectorError,
    GitHubNotFoundError,
    GitHubResponseError,
    KnowledgeValidationError,
    ReleaseError,
    StaleRevisionError,
    StorageError,
    VaultUninitializedError,
)
from careeros.git_oid import is_valid_git_oid
from careeros.vault.cas import (
    GitHubExactCasMutationInput,
    RemoteTreeEntry,
    VaultAmbiguousWriteError,
    execute_graphql_exact_cas_ref_update,
    parse_remote_tree_entries,
)
from careeros.vault.models import ALLOWED_VAULT_WRITE_PATHS, VaultRevisionHandle, VaultStateBundle
from careeros.vault.store import (
    _manifest_digest,
    decode_bundle_from_files,
    validate_vault_write_paths,
)

DEFAULT_MAX_VAULT_BUNDLE_BYTES: Final[int] = 2_097_152
_ALLOWED_REGULAR_FILE_MODES: Final[frozenset[str]] = frozenset({"100644", "100755"})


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
        exact_cas: bool = False,
        expected_repo_node_id: str | None = None,
        for_production: bool = True,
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
        self._exact_cas = exact_cas
        self._expected_repo_node_id = expected_repo_node_id
        self._for_production = for_production

    def _api_url(self, path: str, query: dict[str, str] | None = None) -> str:
        base = f"https://{self._api_host}{path}"
        if query:
            return f"{base}?{urllib.parse.urlencode(query)}"
        return base

    def _repo_prefix(self) -> str:
        owner_q = urllib.parse.quote(self._owner, safe="")
        repo_q = urllib.parse.quote(self._repo, safe="")
        return f"/repos/{owner_q}/{repo_q}"

    def _verify_private_repository_identity(self) -> str:
        try:
            repo_obj, _ = self._client.get_json(self._api_url(self._api_host_path()))
        except GitHubNotFoundError as exc:
            raise StorageError("Target vault repository was not found.") from exc
        if not isinstance(repo_obj, dict):
            raise GitHubResponseError("Repository metadata response must be a JSON object.")

        repo_name = repo_obj.get("name")
        owner_obj = repo_obj.get("owner")
        owner_login = owner_obj.get("login") if isinstance(owner_obj, dict) else None
        node_id = repo_obj.get("node_id")
        is_private = repo_obj.get("private")
        visibility = repo_obj.get("visibility")

        if (
            not isinstance(owner_login, str)
            or owner_login.lower() != self._owner.lower()
            or not isinstance(repo_name, str)
            or repo_name != self._repo
        ):
            raise StorageError("Remote vault repository owner/name contradicts target policy.")
        if not isinstance(node_id, str) or not node_id:
            raise GitHubResponseError("Remote vault repository payload missing immutable node_id.")
        if self._expected_repo_node_id is not None and node_id != self._expected_repo_node_id:
            raise StorageError("Remote vault repository immutable node_id mismatch.")
        if is_private is not True or visibility != "private":
            raise StorageError("Refusing vault operation: target repository is not private.")
        return node_id

    def _api_host_path(self) -> str:
        return self._repo_prefix()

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
        if self._exact_cas and not is_valid_git_oid(sha):
            raise GitHubResponseError("Remote vault branch HEAD is not a valid 40-char Git OID.")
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
        if tree_obj.get("truncated") is True:
            raise StorageError("Remote vault tree response was truncated; refusing unsafe read.")
        paths = {
            item["path"]
            for item in tree_obj["tree"]
            if isinstance(item, dict) and isinstance(item.get("path"), str)
        }
        return base_tree, paths

    def _read_validated_tree(
        self, commit_sha: str
    ) -> tuple[str, set[str], dict[str, RemoteTreeEntry]]:
        prefix = self._repo_prefix()
        commit_obj, _ = self._client.get_json(
            self._api_url(f"{prefix}/git/commits/{urllib.parse.quote(commit_sha, safe='')}")
        )
        base_tree = (
            commit_obj.get("tree", {}).get("sha")
            if isinstance(commit_obj, dict) and isinstance(commit_obj.get("tree"), dict)
            else None
        )
        if not isinstance(base_tree, str) or not is_valid_git_oid(base_tree):
            raise GitHubResponseError("Remote vault commit missing valid base tree SHA.")
        tree_obj, _ = self._client.get_json(
            self._api_url(
                f"{prefix}/git/trees/{urllib.parse.quote(base_tree, safe='')}",
                {"recursive": "1"},
            )
        )
        if not isinstance(tree_obj, dict) or not isinstance(tree_obj.get("tree"), list):
            raise GitHubResponseError("Remote vault tree payload missing 'tree' list.")
        if tree_obj.get("truncated") is True:
            raise StorageError("Remote vault tree response was truncated; refusing unsafe write.")

        entries = parse_remote_tree_entries(tree_obj["tree"])
        managed_files: set[str] = set()
        unrelated: dict[str, RemoteTreeEntry] = {}
        for path, entry in sorted(entries.items()):
            if path == "state":
                if entry.entry_type != "tree" or entry.mode != "040000":
                    raise StorageError("Remote 'state' entry must be a directory tree.")
                continue
            if path.startswith("state/"):
                if path not in ALLOWED_VAULT_WRITE_PATHS:
                    raise StorageError(
                        f"Unexpected managed file in remote vault state directory: '{path}'."
                    )
                if entry.entry_type != "blob" or entry.mode not in _ALLOWED_REGULAR_FILE_MODES:
                    raise StorageError(f"Managed vault path '{path}' must be a regular blob file.")
                managed_files.add(path)
            else:
                unrelated[path] = entry
        return base_tree, managed_files, unrelated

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

    def _verify_commit_contents(
        self,
        *,
        commit_sha: str,
        expected_bundle: VaultStateBundle,
        expected_unrelated: dict[str, RemoteTreeEntry],
    ) -> VaultRevisionHandle:
        _, managed, unrelated = self._read_validated_tree(commit_sha)
        if managed != ALLOWED_VAULT_WRITE_PATHS:
            missing = sorted(ALLOWED_VAULT_WRITE_PATHS - managed)
            raise StorageError(
                f"Prepared or landed commit missing managed vault file: '{missing[0]}'."
            )
        if unrelated != expected_unrelated:
            raise StorageError(
                "Vault commit tree verification failed: unrelated repository entries altered."
            )
        raw_files = {
            rel_path: self._read_file_at_ref(rel_path, commit_sha)
            for rel_path in sorted(ALLOWED_VAULT_WRITE_PATHS)
        }
        reloaded = decode_bundle_from_files(raw_files)
        if (
            reloaded.canonical_data_files() != expected_bundle.canonical_data_files()
            or reloaded.manifest.revision != expected_bundle.manifest.revision
        ):
            raise StorageError("Vault commit content readback contradicts expected state.")
        return VaultRevisionHandle(
            revision_id=commit_sha,
            manifest_digest=_manifest_digest(reloaded.manifest),
        )

    def _write_single_commit(
        self,
        *,
        committed: VaultStateBundle,
        parent_sha: str,
        base_tree: str,
        commit_message: str,
        repo_node_id: str | None = None,
        expected_unrelated: dict[str, RemoteTreeEntry] | None = None,
    ) -> VaultRevisionHandle:
        files_to_write = committed.all_files()
        validate_vault_write_paths(set(files_to_write))
        total_bytes = sum(len(content.encode("utf-8")) for content in files_to_write.values())
        if total_bytes > self._max_bundle_bytes:
            raise StorageError("Vault state bundle exceeds configured max_bundle_bytes.")

        prefix = self._repo_prefix()
        tree_entries: list[dict[str, str]] = [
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

        manifest_dig = _manifest_digest(committed.manifest)
        if not self._exact_cas:
            branch_q = urllib.parse.quote(self._branch, safe="/")
            ref_url = self._api_url(f"{prefix}/git/refs/heads/{branch_q}")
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

        if not is_valid_git_oid(new_commit_sha) or new_commit_sha == parent_sha:
            raise StorageError("Prepared vault commit returned invalid or non-advancing SHA.")
        assert repo_node_id is not None and expected_unrelated is not None

        # Verify prepared commit contents and unrelated-file preservation BEFORE moving branch.
        self._verify_commit_contents(
            commit_sha=new_commit_sha,
            expected_bundle=committed,
            expected_unrelated=expected_unrelated,
        )

        cas_input = GitHubExactCasMutationInput(
            repository_id=repo_node_id,
            branch=self._branch,
            qualified_ref=f"refs/heads/{self._branch}",
            before_oid=parent_sha,
            after_oid=new_commit_sha,
            force=False,
        )
        try:
            execute_graphql_exact_cas_ref_update(
                self._client,
                cas_input=cas_input,
                api_host=self._api_host,
                for_production=self._for_production,
            )
        except VaultAmbiguousWriteError as exc:
            try:
                authoritative_sha = self._read_head_commit_sha()
            except GitHubCollectorError as read_exc:
                raise StorageError(
                    "Authoritative vault readback unavailable after ambiguous exact-CAS write."
                ) from read_exc
            if authoritative_sha == new_commit_sha:
                return self._verify_commit_contents(
                    commit_sha=new_commit_sha,
                    expected_bundle=committed,
                    expected_unrelated=expected_unrelated,
                )
            if authoritative_sha == parent_sha:
                raise StaleRevisionError(
                    "Ambiguous exact-CAS update did not land; HEAD unchanged."
                ) from exc
            raise StaleRevisionError(
                "Concurrent external operation advanced vault HEAD during ambiguous write."
            ) from exc

        post_head = self._read_head_commit_sha()
        if post_head != new_commit_sha:
            raise StorageError("Post-write vault branch HEAD contradicts exact-CAS commit SHA.")
        return self._verify_commit_contents(
            commit_sha=new_commit_sha,
            expected_bundle=committed,
            expected_unrelated=expected_unrelated,
        )

    def load_bundle(self) -> tuple[VaultStateBundle, VaultRevisionHandle]:
        """Load and validate all canonical state files from one immutable vault commit SHA."""
        if self._exact_cas:
            self._verify_private_repository_identity()
        commit_sha = self._read_head_commit_sha()
        if self._exact_cas:
            _, present_state, _ = self._read_validated_tree(commit_sha)
        else:
            _, tree_paths = self._read_commit_tree_info(commit_sha)
            present_state = set(ALLOWED_VAULT_WRITE_PATHS & tree_paths)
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
        if self._exact_cas and self._for_production:
            raise ReleaseError(
                "Production exact-CAS vault initialization is disabled until Phase 8.",
                code="PRODUCTION_VAULT_MUTATION_DISABLED",
            )
        try:
            validated = VaultStateBundle.model_validate(
                bundle.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Invalid vault bundle provided to initialize.") from exc

        repo_node_id: str | None = None
        if self._exact_cas:
            repo_node_id = self._verify_private_repository_identity()
            if not is_valid_git_oid(expected_base_commit_sha):
                raise StorageError("expected_base_commit_sha must be a valid 40-char Git OID.")

        head_sha = self._read_head_commit_sha()
        if head_sha != expected_base_commit_sha:
            raise StaleRevisionError(
                f"Initialization base conflict: expected '{expected_base_commit_sha}', "
                f"found '{head_sha}'."
            )

        expected_unrelated: dict[str, RemoteTreeEntry] | None = None
        if self._exact_cas:
            base_tree, managed, unrelated = self._read_validated_tree(expected_base_commit_sha)
            if managed:
                raise StorageError("Cannot initialize vault: CareerOS state files already exist.")
            expected_unrelated = unrelated
        else:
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
            repo_node_id=repo_node_id,
            expected_unrelated=expected_unrelated,
        )

    def commit_bundle(
        self,
        bundle: VaultStateBundle,
        *,
        expected_revision: str,
        commit_message: str = "chore(vault): atomic state update",
    ) -> VaultRevisionHandle:
        """Atomically commit all state files in a single Git commit with CAS check."""
        if self._exact_cas and self._for_production:
            raise ReleaseError(
                "Production exact-CAS vault commit is disabled until Phase 8.",
                code="PRODUCTION_VAULT_MUTATION_DISABLED",
            )
        try:
            validated = VaultStateBundle.model_validate(
                bundle.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Invalid vault bundle provided to commit.") from exc

        repo_node_id: str | None = None
        if self._exact_cas:
            repo_node_id = self._verify_private_repository_identity()
            if not is_valid_git_oid(expected_revision):
                raise StorageError("expected_revision must be a valid 40-char Git OID.")

        current_bundle, current_handle = self.load_bundle()
        if current_handle.revision_id != expected_revision:
            raise StaleRevisionError(
                f"Revision conflict: expected '{expected_revision}', "
                f"found '{current_handle.revision_id}'."
            )
        if validated.canonical_data_files() == current_bundle.canonical_data_files():
            return current_handle

        expected_unrelated: dict[str, RemoteTreeEntry] | None = None
        if self._exact_cas:
            base_tree, _, unrelated = self._read_validated_tree(expected_revision)
            expected_unrelated = unrelated
        else:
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
            repo_node_id=repo_node_id,
            expected_unrelated=expected_unrelated,
        )

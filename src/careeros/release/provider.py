"""Provider-native Git object preparation & exact-CAS ref update contracts (`T-702` Part 2B).

Models GitHub's official REST Git Data API (`blobs` with base64 encoding, `trees` with
`base_tree`, and `commits`) separately from GitHub GraphQL `updateRefs` (`RefUpdate` with
exact `beforeOid`, `afterOid`, and `force: false`). Production network writes remain disabled.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Final, Literal, Protocol

from pydantic import Field, StrictBool, StrictStr

from careeros.errors import ReleaseError, StaleRevisionError
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel
from careeros.release.models import sha256_bytes

_GIT_OID_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}$")
_DEFAULT_FILE_MODE: Final[str] = "100644"


def is_valid_git_oid(sha: str) -> bool:
    """Return True if `sha` is a lowercase 40-character hexadecimal Git object ID."""
    return bool(_GIT_OID_RE.fullmatch(sha))


def _git_blob_oid(content: bytes) -> str:
    header = f"blob {len(content)}\0".encode("ascii")
    return hashlib.sha1(header + content, usedforsecurity=False).hexdigest()


def _git_tree_oid(entries: dict[str, tuple[str, str]]) -> str:
    lines = [
        f"{mode} {path} {blob_oid}\n".encode() for path, (mode, blob_oid) in sorted(entries.items())
    ]
    body = b"".join(lines)
    header = f"tree {len(body)}\0".encode("ascii")
    return hashlib.sha1(header + body, usedforsecurity=False).hexdigest()


def _git_commit_oid(*, tree_sha: str, parent_shas: tuple[str, ...], message: str) -> str:
    parts = [f"tree {tree_sha}\n"]
    for parent in parent_shas:
        parts.append(f"parent {parent}\n")
    parts.append(f"\n{message}\n")
    body = "".join(parts).encode("utf-8")
    header = f"commit {len(body)}\0".encode("ascii")
    return hashlib.sha1(header + body, usedforsecurity=False).hexdigest()


class PreparedNativeCommit(StrictBaseModel):
    """Unpublished provider-native Git commit prepared before branch ref mutation."""

    repository: NonEmptyStr = Field(max_length=200)
    branch: NonEmptyStr = Field(max_length=128)
    qualified_ref: NonEmptyStr = Field(max_length=200)
    base_commit_sha: NonEmptyStr = Field(max_length=128)
    prepared_commit_sha: NonEmptyStr = Field(max_length=128)
    prepared_tree_sha: NonEmptyStr = Field(max_length=128)
    artifact_digests: dict[StrictStr, Sha256Digest]
    plan_digest: Sha256Digest
    supports_exact_ref_cas: StrictBool = True


class ProviderNativeCommitReadback(StrictBaseModel):
    """Independent repository readback confirming commit ancestry, tree, and exact bytes."""

    repository: NonEmptyStr = Field(max_length=200)
    branch: NonEmptyStr = Field(max_length=128)
    commit_sha: NonEmptyStr = Field(max_length=128)
    parent_shas: tuple[StrictStr, ...]
    tree_sha: NonEmptyStr = Field(max_length=128)
    file_digests: dict[StrictStr, Sha256Digest]
    file_modes: dict[StrictStr, StrictStr] = Field(default_factory=dict)


class ProviderNativeTransientError(ReleaseError):
    """Retryable transport error raised before a provider-native ref update lands."""


class ProviderNativeAmbiguousError(ReleaseError):
    """Ambiguous transport timeout where a ref update may or may not have landed."""


class ProviderNativeTransportProtocol(Protocol):
    """Separates native object preparation, exact-CAS ref update, and independent readback."""

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]: ...

    @property
    def supports_exact_ref_cas(self) -> bool: ...

    def read_head_commit(self, repository: str, branch: str) -> str: ...

    def read_tree_paths(self, repository: str, commit_sha: str) -> frozenset[str]: ...

    def prepare_native_commit(
        self,
        *,
        repository: str,
        branch: str,
        base_commit_sha: str,
        files: dict[str, bytes],
        commit_message: str,
        plan_digest: Sha256Digest,
    ) -> PreparedNativeCommit: ...

    def update_ref_exact_cas(
        self,
        *,
        repository: str,
        branch: str,
        qualified_ref: str,
        before_oid: str,
        after_oid: str,
        force: bool = False,
    ) -> str: ...

    def read_commit_and_artifacts(
        self,
        *,
        repository: str,
        branch: str,
        commit_sha: str,
        artifact_paths: frozenset[str],
    ) -> ProviderNativeCommitReadback: ...


class _MockCommitObject:
    __slots__ = ("commit_sha", "entries", "message", "parent_shas", "tree_sha")

    def __init__(
        self,
        *,
        commit_sha: str,
        tree_sha: str,
        parent_shas: tuple[str, ...],
        message: str,
        entries: dict[str, tuple[str, str]],
    ) -> None:
        self.commit_sha = commit_sha
        self.tree_sha = tree_sha
        self.parent_shas = parent_shas
        self.message = message
        self.entries = entries


class MockGitHubNativeTransport:
    """Deterministic mocked GitHub REST Git Data + GraphQL `updateRefs` transport.

    Strictly separates object creation (`prepare_native_commit`, using `base64` blob encoding
    and `base_tree` preservation) from atomic branch mutation (`update_ref_exact_cas`, modeling
    a single GraphQL `RefUpdate` with `beforeOid`, `afterOid`, and `force: false`).
    Never performs real network calls.
    """

    def __init__(
        self,
        *,
        repository: str,
        branch: str = "main",
        initial_commit_sha: str,
        initial_files: dict[str, bytes],
        initial_modes: dict[str, str] | None = None,
        supports_exact_ref_cas: bool = True,
        fail_transient_count: int = 0,
        ambiguous_after_write: bool = False,
        malformed_response: bool = False,
        read_head_error: bool = False,
        corrupt_readback_digest: bool = False,
    ) -> None:
        if not is_valid_git_oid(initial_commit_sha):
            raise ValueError("initial_commit_sha must be a 40-char lowercase hex Git OID.")
        self._repository = repository
        self._branch = branch
        self._supports_exact_ref_cas = supports_exact_ref_cas
        self._fail_transient_remaining = fail_transient_count
        self._ambiguous_after_write = ambiguous_after_write
        self._malformed_response = malformed_response
        self._read_head_error = read_head_error
        self._corrupt_readback_digest = corrupt_readback_digest

        self._blobs: dict[str, bytes] = {}
        self._commits: dict[str, _MockCommitObject] = {}
        self.blob_encodings: dict[str, str] = {}
        self.prepare_calls: int = 0
        self.update_ref_calls: int = 0
        self.last_update_refs_payload: dict[str, str | bool] | None = None

        entries: dict[str, tuple[str, str]] = {}
        for path, raw in sorted(initial_files.items()):
            b_oid = _git_blob_oid(raw)
            self._blobs[b_oid] = raw
            mode = (initial_modes or {}).get(path, _DEFAULT_FILE_MODE)
            entries[path] = (mode, b_oid)
        tree_sha = _git_tree_oid(entries)
        self._commits[initial_commit_sha] = _MockCommitObject(
            commit_sha=initial_commit_sha,
            tree_sha=tree_sha,
            parent_shas=(),
            message="initial",
            entries=entries,
        )
        self._head_sha = initial_commit_sha

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]:
        return "synthetic"

    @property
    def supports_exact_ref_cas(self) -> bool:
        return self._supports_exact_ref_cas

    def _check_target(self, repository: str, branch: str | None = None) -> None:
        if repository != self._repository:
            raise ReleaseError(
                "Deployment target repository mismatch.",
                code="DEPLOYMENT_TARGET_MISMATCH",
            )
        if branch is not None and branch != self._branch:
            raise ReleaseError(
                "Deployment target branch mismatch.",
                code="DEPLOYMENT_TARGET_MISMATCH",
            )

    def advance_external_head(
        self,
        new_commit_sha: str,
        *,
        files: dict[str, bytes] | None = None,
    ) -> None:
        """Simulate an unrelated external commit advancing the target branch HEAD."""
        if not is_valid_git_oid(new_commit_sha):
            raise ValueError("new_commit_sha must be a 40-char lowercase hex Git OID.")
        base = self._commits[self._head_sha]
        entries = dict(base.entries)
        for path, raw in sorted((files or {}).items()):
            b_oid = _git_blob_oid(raw)
            self._blobs[b_oid] = raw
            entries[path] = (entries.get(path, (_DEFAULT_FILE_MODE, b_oid))[0], b_oid)
        tree_sha = _git_tree_oid(entries)
        self._commits[new_commit_sha] = _MockCommitObject(
            commit_sha=new_commit_sha,
            tree_sha=tree_sha,
            parent_shas=(self._head_sha,),
            message="external advance",
            entries=entries,
        )
        self._head_sha = new_commit_sha

    def set_read_head_error(self, enabled: bool) -> None:
        """Toggle deterministic read failure for fail-closed reconciliation tests."""
        self._read_head_error = enabled

    def read_head_commit(self, repository: str, branch: str) -> str:
        self._check_target(repository, branch)
        if self._read_head_error:
            raise ProviderNativeTransientError(
                "Simulated provider read failure.",
                code="PROVIDER_READ_FAILED",
            )
        return self._head_sha

    def read_tree_paths(self, repository: str, commit_sha: str) -> frozenset[str]:
        self._check_target(repository)
        commit = self._commits.get(commit_sha)
        if commit is None:
            raise ReleaseError("Unknown commit SHA in mocked transport.", code="COMMIT_UNKNOWN")
        return frozenset(commit.entries)

    def read_file(self, commit_sha: str, path: str) -> bytes | None:
        commit = self._commits.get(commit_sha)
        if commit is None:
            return None
        entry = commit.entries.get(path)
        return self._blobs.get(entry[1]) if entry is not None else None

    def read_file_mode(self, commit_sha: str, path: str) -> str | None:
        commit = self._commits.get(commit_sha)
        if commit is None:
            return None
        entry = commit.entries.get(path)
        return entry[0] if entry is not None else None

    def prepare_native_commit(
        self,
        *,
        repository: str,
        branch: str,
        base_commit_sha: str,
        files: dict[str, bytes],
        commit_message: str,
        plan_digest: Sha256Digest,
    ) -> PreparedNativeCommit:
        """Create Git blobs (base64), tree (from `base_tree`), and commit without moving HEAD."""
        self._check_target(repository, branch)
        if not is_valid_git_oid(base_commit_sha):
            raise ReleaseError("Invalid base_commit_sha Git OID.", code="INVALID_GIT_OID")
        base_commit = self._commits.get(base_commit_sha)
        if base_commit is None:
            raise ReleaseError("Base commit SHA not found.", code="COMMIT_UNKNOWN")

        self.prepare_calls += 1
        # Preserve unrelated entries and existing file modes via base_tree semantics.
        new_entries = dict(base_commit.entries)
        artifact_digests: dict[str, Sha256Digest] = {}
        for path, raw in sorted(files.items()):
            encoded = base64.b64encode(raw).decode("ascii")
            decoded = base64.b64decode(encoded.encode("ascii"))
            self.blob_encodings[path] = "base64"
            b_oid = _git_blob_oid(decoded)
            self._blobs[b_oid] = decoded
            existing_mode = new_entries.get(path, (_DEFAULT_FILE_MODE, ""))[0]
            new_entries[path] = (existing_mode, b_oid)
            artifact_digests[path] = sha256_bytes(decoded)

        new_tree_sha = _git_tree_oid(new_entries)
        new_commit_sha = _git_commit_oid(
            tree_sha=new_tree_sha,
            parent_shas=(base_commit_sha,),
            message=commit_message,
        )
        self._commits[new_commit_sha] = _MockCommitObject(
            commit_sha=new_commit_sha,
            tree_sha=new_tree_sha,
            parent_shas=(base_commit_sha,),
            message=commit_message,
            entries=new_entries,
        )
        return PreparedNativeCommit(
            repository=repository,
            branch=branch,
            qualified_ref=f"refs/heads/{branch}",
            base_commit_sha=base_commit_sha,
            prepared_commit_sha=new_commit_sha,
            prepared_tree_sha=new_tree_sha,
            artifact_digests=artifact_digests,
            plan_digest=plan_digest,
            supports_exact_ref_cas=self._supports_exact_ref_cas,
        )

    def update_ref_exact_cas(
        self,
        *,
        repository: str,
        branch: str,
        qualified_ref: str,
        before_oid: str,
        after_oid: str,
        force: bool = False,
    ) -> str:
        """Apply single GraphQL `updateRefs` `RefUpdate` with exact `beforeOid` CAS."""
        self._check_target(repository, branch)
        if not self._supports_exact_ref_cas:
            raise ReleaseError(
                "Provider does not guarantee exact compare-and-swap ref updates.",
                code="CAS_UNSUPPORTED",
            )
        if force:
            raise ReleaseError(
                "Force-push reference updates are unconditionally forbidden.",
                code="FORCE_PUSH_FORBIDDEN",
            )
        expected_ref = f"refs/heads/{branch}"
        if qualified_ref != expected_ref:
            raise ReleaseError(
                f"Expected qualified ref '{expected_ref}', got '{qualified_ref}'.",
                code="QUALIFIED_REF_MISMATCH",
            )
        if not is_valid_git_oid(before_oid) or not is_valid_git_oid(after_oid):
            raise ReleaseError(
                "beforeOid and afterOid must be valid 40-char Git OIDs.",
                code="INVALID_GIT_OID",
            )
        if before_oid == after_oid:
            raise ReleaseError(
                "Ref update afterOid must differ from beforeOid.",
                code="REF_UPDATE_NOOP_REJECTED",
            )
        if after_oid not in self._commits:
            raise ReleaseError(
                "Prepared commit OID does not exist on provider.",
                code="PREPARED_COMMIT_UNKNOWN",
            )

        self.update_ref_calls += 1
        self.last_update_refs_payload = {
            "name": qualified_ref,
            "beforeOid": before_oid,
            "afterOid": after_oid,
            "force": False,
        }
        if self._fail_transient_remaining > 0:
            self._fail_transient_remaining -= 1
            raise ProviderNativeTransientError(
                "Simulated transient error before ref update.",
                code="TRANSPORT_TRANSIENT_ERROR",
            )
        if self._head_sha != before_oid:
            raise StaleRevisionError(
                f"Exact CAS conflict: expected beforeOid '{before_oid}', "
                f"actual HEAD '{self._head_sha}'."
            )
        self._head_sha = after_oid
        if self._malformed_response:
            self._malformed_response = False
            raise ReleaseError(
                "Malformed GraphQL updateRefs response payload.",
                code="PROVIDER_MALFORMED_RESPONSE",
            )
        if self._ambiguous_after_write:
            self._ambiguous_after_write = False
            raise ProviderNativeAmbiguousError(
                "Simulated timeout after GraphQL updateRefs landed.",
                code="TRANSPORT_AMBIGUOUS_TIMEOUT",
            )
        return self._head_sha

    def read_commit_and_artifacts(
        self,
        *,
        repository: str,
        branch: str,
        commit_sha: str,
        artifact_paths: frozenset[str],
    ) -> ProviderNativeCommitReadback:
        """Independently read commit ancestry, tree SHA, modes, and approved artifact digests."""
        self._check_target(repository, branch)
        if self._read_head_error:
            raise ProviderNativeTransientError(
                "Simulated provider readback failure.",
                code="PROVIDER_READ_FAILED",
            )
        if not is_valid_git_oid(commit_sha):
            raise ReleaseError("Invalid commit_sha Git OID.", code="INVALID_GIT_OID")
        commit = self._commits.get(commit_sha)
        if commit is None:
            raise ReleaseError("Unknown commit SHA on readback.", code="COMMIT_UNKNOWN")

        file_digests: dict[str, Sha256Digest] = {}
        file_modes: dict[str, str] = {}
        for path in sorted(artifact_paths):
            entry = commit.entries.get(path)
            if entry is None:
                continue
            mode, b_oid = entry
            raw = self._blobs[b_oid]
            digest = sha256_bytes(raw)
            if self._corrupt_readback_digest:
                digest = f"sha256:{'0' * 64}"
            file_digests[path] = digest
            file_modes[path] = mode

        return ProviderNativeCommitReadback(
            repository=repository,
            branch=branch,
            commit_sha=commit.commit_sha,
            parent_shas=commit.parent_shas,
            tree_sha=commit.tree_sha,
            file_digests=file_digests,
            file_modes=file_modes,
        )


class DisabledProductionNativeTransport:
    """Explicit production provider-native transport that refuses all live operations."""

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]:
        return "production"

    @property
    def supports_exact_ref_cas(self) -> bool:
        return False

    def read_head_commit(self, repository: str, branch: str) -> str:
        raise ReleaseError(
            "Production provider-native transport is disabled.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    def read_tree_paths(self, repository: str, commit_sha: str) -> frozenset[str]:
        raise ReleaseError(
            "Production provider-native transport is disabled.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    def prepare_native_commit(
        self,
        *,
        repository: str,
        branch: str,
        base_commit_sha: str,
        files: dict[str, bytes],
        commit_message: str,
        plan_digest: Sha256Digest,
    ) -> PreparedNativeCommit:
        raise ReleaseError(
            "Production provider-native transport is disabled.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    def update_ref_exact_cas(
        self,
        *,
        repository: str,
        branch: str,
        qualified_ref: str,
        before_oid: str,
        after_oid: str,
        force: bool = False,
    ) -> str:
        raise ReleaseError(
            "Production provider-native transport is disabled.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    def read_commit_and_artifacts(
        self,
        *,
        repository: str,
        branch: str,
        commit_sha: str,
        artifact_paths: frozenset[str],
    ) -> ProviderNativeCommitReadback:
        raise ReleaseError(
            "Production provider-native transport is disabled.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )


def verify_native_readback(
    readback: ProviderNativeCommitReadback,
    *,
    expected_repository: str,
    expected_branch: str,
    expected_parent_sha: str,
    expected_commit_sha: str,
    expected_tree_sha: str,
    expected_artifact_digests: dict[str, Sha256Digest],
) -> tuple[bool, list[str]]:
    """Fail-closed verification of independent commit readback against persisted plan."""
    errors: list[str] = []
    if readback.repository != expected_repository:
        errors.append("readback_repository_mismatch")
    if readback.branch != expected_branch:
        errors.append("readback_branch_mismatch")
    if readback.commit_sha != expected_commit_sha:
        errors.append("readback_commit_sha_mismatch")
    if readback.parent_shas != (expected_parent_sha,):
        errors.append("readback_parent_sha_mismatch")
    if readback.tree_sha != expected_tree_sha:
        errors.append("readback_tree_sha_mismatch")
    if dict(sorted(readback.file_digests.items())) != dict(
        sorted(expected_artifact_digests.items())
    ):
        errors.append("readback_artifact_digests_mismatch")
    return not errors, sorted(set(errors))

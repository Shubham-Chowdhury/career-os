"""GitHub GraphQL `updateRefs` exact-CAS boundary & tree entry validation (`017-B`).

Implements GitHub's GraphQL `updateRefs` mutation (`UpdateRefsInput` with
`repositoryId`, `name`, `beforeOid`, `afterOid`, and `force: false`) without
REST `PATCH` fallback or circular imports. Production network mutation remains
disabled until Phase 8 live qualification.
"""

from __future__ import annotations

from typing import Final, Literal

from pydantic import Field, StrictBool

from careeros.collectors.transport import DEFAULT_GITHUB_API_HOST, RateLimitedGitHubClient
from careeros.errors import (
    GitHubCollectorError,
    GitHubResponseError,
    ReleaseError,
    StaleRevisionError,
    StorageError,
)
from careeros.git_oid import is_valid_git_oid
from careeros.knowledge.entities import NonEmptyStr
from careeros.models.common import StrictBaseModel

_ALLOWED_TREE_TYPES: Final[frozenset[str]] = frozenset({"blob", "tree"})
_ALLOWED_TREE_MODES: Final[frozenset[str]] = frozenset({"100644", "100755", "040000", "120000"})

_UPDATE_REFS_MUTATION: Final[str] = (
    "mutation UpdateVaultRefExactCas($input: UpdateRefsInput!) {"
    " updateRefs(input: $input) { clientMutationId } "
    "}"
)


class RemoteTreeEntry(StrictBaseModel):
    """Validated GitHub recursive tree entry used for exact preservation checks."""

    path: NonEmptyStr = Field(max_length=512)
    entry_type: Literal["blob", "tree"]
    mode: NonEmptyStr = Field(max_length=16)
    sha: NonEmptyStr = Field(max_length=64)


def is_safe_tree_path(path: str) -> bool:
    """Reject empty, whitespace-padded, absolute, traversal, or control-char paths."""
    if not path or path != path.strip():
        return False
    if "\x00" in path or "\\" in path or path.startswith("/") or "//" in path:
        return False
    return all(part not in {"", ".", ".."} for part in path.split("/"))


def parse_remote_tree_entries(raw_tree: list[object]) -> dict[str, RemoteTreeEntry]:
    """Validate every recursive GitHub tree entry and reject duplicates."""
    entries: dict[str, RemoteTreeEntry] = {}
    for item in raw_tree:
        if not isinstance(item, dict):
            raise GitHubResponseError("Remote tree entry must be a JSON object.")
        path = item.get("path")
        entry_type = item.get("type")
        mode = item.get("mode")
        sha = item.get("sha")
        if (
            not isinstance(path, str)
            or not is_safe_tree_path(path)
            or not isinstance(entry_type, str)
            or entry_type not in _ALLOWED_TREE_TYPES
            or not isinstance(mode, str)
            or mode not in _ALLOWED_TREE_MODES
            or not isinstance(sha, str)
            or not is_valid_git_oid(sha)
        ):
            raise GitHubResponseError("Remote tree entry failed path/type/mode/OID validation.")
        if path in entries:
            raise StorageError(f"Duplicate path rejected in remote tree: '{path}'.")
        validated_type: Literal["blob", "tree"] = "blob" if entry_type == "blob" else "tree"
        entries[path] = RemoteTreeEntry(
            path=path,
            entry_type=validated_type,
            mode=mode,
            sha=sha,
        )
    return entries


class GitHubExactCasMutationInput(StrictBaseModel):
    """Validated input for a single non-forced GraphQL `updateRefs` CAS update."""

    repository_id: NonEmptyStr = Field(max_length=128)
    branch: NonEmptyStr = Field(max_length=128)
    qualified_ref: NonEmptyStr = Field(max_length=200)
    before_oid: NonEmptyStr = Field(max_length=64)
    after_oid: NonEmptyStr = Field(max_length=64)
    force: StrictBool = False


class VaultAmbiguousWriteError(GitHubCollectorError):
    """Raised when GraphQL `updateRefs` encounters an ambiguous network/5xx error."""


def execute_graphql_exact_cas_ref_update(
    client: RateLimitedGitHubClient,
    *,
    cas_input: GitHubExactCasMutationInput,
    api_host: str = DEFAULT_GITHUB_API_HOST,
    for_production: bool = True,
) -> None:
    """Execute GraphQL `updateRefs` with explicit `beforeOid`, `afterOid`, and `force: false`.

    Never falls back to REST `PATCH`. Fails closed when `for_production=True`.
    """
    if for_production:
        raise ReleaseError(
            "Production GraphQL exact-CAS vault mutation is disabled until Phase 8.",
            code="PRODUCTION_VAULT_MUTATION_DISABLED",
        )
    if cas_input.force:
        raise StorageError("Force-push ref updates are unconditionally forbidden.")
    expected_ref = f"refs/heads/{cas_input.branch}"
    if cas_input.qualified_ref != expected_ref:
        raise StorageError("Qualified ref does not match authorized target branch.")
    if not is_valid_git_oid(cas_input.before_oid) or not is_valid_git_oid(cas_input.after_oid):
        raise StorageError("Exact-CAS update requires valid 40-char lowercase Git OIDs.")
    if cas_input.before_oid == cas_input.after_oid:
        raise StorageError("Exact-CAS update afterOid must advance beyond beforeOid.")

    payload: dict[str, object] = {
        "query": _UPDATE_REFS_MUTATION,
        "variables": {
            "input": {
                "repositoryId": cas_input.repository_id,
                "refUpdates": [
                    {
                        "name": cas_input.qualified_ref,
                        "beforeOid": cas_input.before_oid,
                        "afterOid": cas_input.after_oid,
                        "force": False,
                    }
                ],
            }
        },
    }
    graphql_url = f"https://{api_host}/graphql"
    try:
        resp_obj, _ = client.post_json(graphql_url, payload)
    except GitHubCollectorError as exc:
        raise VaultAmbiguousWriteError(
            "Exact-CAS GraphQL ref update encountered an ambiguous transport failure."
        ) from exc

    if not isinstance(resp_obj, dict):
        raise GitHubResponseError("GraphQL updateRefs response must be a JSON object.")

    raw_errors = resp_obj.get("errors")
    if raw_errors is not None:
        if not isinstance(raw_errors, list) or not raw_errors:
            raise GitHubResponseError("GraphQL updateRefs returned malformed errors payload.")
        conflict_tokens = ("beforeoid", "mismatch", "stale", "conflict", "not fast-forward")
        for err in raw_errors:
            msg = str(err.get("message", "") if isinstance(err, dict) else "").lower()
            if any(tok in msg for tok in conflict_tokens):
                raise StaleRevisionError("Exact-CAS ref update rejected due to revision conflict.")
        raise GitHubResponseError("GraphQL updateRefs mutation returned an error.")

    data = resp_obj.get("data")
    update_refs = data.get("updateRefs") if isinstance(data, dict) else None
    if not isinstance(update_refs, dict):
        raise GitHubResponseError("GraphQL updateRefs response missing 'data.updateRefs' object.")

"""Production vault bootstrap & private execution boundary (`Phase 8`, `T-801 Part 1`).

Provides canonical empty vault bundle construction, fail-closed local directory
bootstrap with symlink/unexpected-file guards (note: `FileVaultStorage` performs
individual atomic file replacements in an isolated directory, not a distributed
all-files atomic transaction), and a fail-closed remote GitHub vault
preflight/bootstrap guard enforcing private visibility, repository identity,
non-truncated recursive tree validation, exact unrelated-entry preservation,
post-write readback, and production mutation lockout until Phase 8 qualification.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Literal, Protocol

from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.collectors.models import GitHubTokenCredential
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    HttpResponse,
    HttpTransport,
    RateLimitedGitHubClient,
)
from careeros.errors import (
    GitHubNotFoundError,
    GitHubResponseError,
    KnowledgeValidationError,
    ReleaseError,
    StaleRevisionError,
    StorageError,
)
from careeros.git_oid import is_valid_git_oid
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.vault.cas import RemoteTreeEntry, parse_remote_tree_entries
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.models import (
    ALLOWED_VAULT_WRITE_PATHS,
    VAULT_SCHEMA_VERSION,
    VaultStateBundle,
)
from careeros.vault.store import (
    FileVaultStorage,
    _manifest_digest,
    decode_bundle_from_files,
    validate_vault_write_paths,
)

_RUN_ID_RE: Final[re.Pattern[str]] = re.compile(r"^run_[a-zA-Z0-9_-]{3,64}$")
_ALLOWED_REGULAR_FILE_MODES: Final[frozenset[str]] = frozenset({"100644", "100755"})
MAX_VAULT_INIT_LIFETIME_SECONDS: Final[int] = 3600
DEFAULT_VAULT_INIT_CLOCK_SKEW_SECONDS: Final[int] = 60
MAX_VAULT_INIT_CLOCK_SKEW_SECONDS: Final[int] = 300
EXPECTED_VAULT_INIT_CONFIRMATION: Final[str] = "CONFIRM_PRIVATE_VAULT_INITIALIZATION"


class VaultBootstrapReport(StrictBaseModel):
    """Sanitized outcome of canonical vault bootstrap preparation or validation."""

    status: Literal["initialized", "already_initialized"]
    schema_version: Literal["1.0.0"] = "1.0.0"
    revision: StrictInt = Field(ge=0)
    revision_id: NonEmptyStr = Field(max_length=128)
    manifest_digest: Sha256Digest
    file_paths: tuple[StrictStr, ...]
    mutated: StrictBool
    reconciliation_completed: StrictBool = False
    production_publishing_enabled: StrictBool = False


class RemoteVaultTargetPolicy(StrictBaseModel):
    """Fail-closed policy binding remote vault target identity, visibility, and CAS."""

    expected_owner: NonEmptyStr = Field(max_length=128)
    expected_repo: NonEmptyStr = Field(max_length=128)
    expected_branch: NonEmptyStr = Field(default="main", max_length=128)
    expected_repo_node_id: StrictStr | None = Field(default=None, max_length=128)
    require_private: StrictBool = True
    require_exact_cas: StrictBool = True
    allow_simulated_rest_mutation: StrictBool = False
    for_production: StrictBool = True


class RemoteVaultPreflightResult(StrictBaseModel):
    """Sanitized preflight result for a remote private vault repository."""

    owner: NonEmptyStr = Field(max_length=128)
    repo: NonEmptyStr = Field(max_length=128)
    branch: NonEmptyStr = Field(max_length=128)
    repo_node_id: NonEmptyStr = Field(max_length=128)
    visibility: Literal["private"]
    head_commit_sha: NonEmptyStr = Field(max_length=128)
    base_tree_sha: NonEmptyStr = Field(max_length=128)
    vault_state: Literal["uninitialized", "initialized"]
    unrelated_entries: dict[StrictStr, RemoteTreeEntry]
    unrelated_files_count: StrictInt = Field(ge=0)


class PrivateVaultQualificationReport(StrictBaseModel):
    """Sanitized read-only qualification outcome with no credentials, PII, or repo names."""

    status: Literal["qualified_uninitialized", "qualified_initialized"]
    visibility: Literal["private"] = "private"
    vault_state: Literal["uninitialized", "initialized"]
    branch: NonEmptyStr = Field(max_length=128)
    head_commit_sha: NonEmptyStr = Field(max_length=128)
    canonical_bundle_revision: Literal[0] = 0
    canonical_manifest_digest: Sha256Digest
    canonical_file_count: Literal[6] = 6
    unrelated_files_count: StrictInt = Field(ge=0)
    read_only_enforced: Literal[True] = True
    mutated: Literal[False] = False
    production_publishing_enabled: Literal[False] = False
    production_scheduling_enabled: Literal[False] = False


class PreActivationQualificationReport(StrictBaseModel):
    """Sanitized read-only pre-activation qualification report (never an auth receipt)."""

    status: Literal["qualified_uninitialized", "already_initialized"]
    visibility: Literal["private"] = "private"
    vault_state: Literal["uninitialized", "initialized"]
    branch: NonEmptyStr = Field(max_length=128)
    head_commit_sha: NonEmptyStr = Field(max_length=64)
    careeros_app_sha: NonEmptyStr = Field(max_length=64)
    canonical_schema_version: Literal["1.0.0"] = "1.0.0"
    canonical_bundle_revision: Literal[0] = 0
    canonical_file_count: Literal[6] = 6
    canonical_manifest_digest: Sha256Digest
    canonical_bundle_digest: Sha256Digest
    canonical_file_digests: dict[StrictStr, Sha256Digest]
    unrelated_files_count: StrictInt = Field(ge=0)
    authorization_readiness: Literal["pending_owner_authorization"] = "pending_owner_authorization"
    workflow_readiness: Literal["disabled_template_only"] = "disabled_template_only"
    cost_readiness_status: Literal[
        "verified_current",
        "historical_only_recheck_required",
        "pending",
    ] = "pending"
    read_only_enforced: Literal[True] = True
    live_mutation_authorized: Literal[False] = False
    credentials_provisioned: Literal[False] = False
    owner_consent_verified: Literal[False] = False
    provider_write_qualified: Literal[False] = False
    mutated: Literal[False] = False
    production_publishing_enabled: Literal[False] = False
    production_scheduling_enabled: Literal[False] = False


class VaultInitializationPlan(StrictBaseModel):
    """Read-only, non-authorizing initialization preparation plan for private `career-vault`."""

    operation_purpose: Literal["runtime_vault_initialization"] = "runtime_vault_initialization"
    expected_owner: NonEmptyStr = Field(max_length=128)
    expected_repo: NonEmptyStr = Field(max_length=128)
    expected_repo_node_id: NonEmptyStr = Field(max_length=128)
    expected_branch: NonEmptyStr = Field(default="main", max_length=128)
    expected_qualified_ref: NonEmptyStr = Field(max_length=200)
    expected_head_sha: NonEmptyStr = Field(max_length=64)
    base_tree_sha: NonEmptyStr = Field(max_length=64)
    careeros_app_sha: NonEmptyStr = Field(max_length=64)
    expected_vault_state: Literal["uninitialized"] = "uninitialized"
    initialization_now: UtcDatetime
    initialization_run_id: NonEmptyStr = Field(max_length=128)
    canonical_file_paths: tuple[StrictStr, ...]
    canonical_schema_version: Literal["1.0.0"] = "1.0.0"
    canonical_bundle_revision: Literal[0] = 0
    canonical_manifest_digest: Sha256Digest
    canonical_bundle_digest: Sha256Digest
    canonical_file_digests: dict[StrictStr, Sha256Digest]
    unrelated_entries_digest: Sha256Digest
    plan_digest: Sha256Digest
    unrelated_files_count: StrictInt = Field(ge=0)
    read_only_prepared: Literal[True] = True
    authorized_for_execution: Literal[False] = False
    mutated: Literal[False] = False


class VaultInitializationAuthorization(StrictBaseModel):
    """Untrusted caller-supplied authorization claim verified before any future write."""

    authorization_id: NonEmptyStr = Field(max_length=128)
    operation_purpose: NonEmptyStr = Field(max_length=64)
    issuer_id: StrictStr = ""
    key_id: StrictStr = ""
    owner_scope: NonEmptyStr = Field(max_length=128)
    expected_owner: NonEmptyStr = Field(max_length=128)
    expected_repo: NonEmptyStr = Field(max_length=128)
    expected_repo_node_id: NonEmptyStr = Field(max_length=128)
    expected_branch: NonEmptyStr = Field(max_length=128)
    expected_head_sha: NonEmptyStr = Field(max_length=64)
    careeros_app_sha: NonEmptyStr = Field(max_length=64)
    canonical_bundle_digest: Sha256Digest
    plan_digest: Sha256Digest | None = None
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    issued_at: datetime
    expires_at: datetime
    signature: StrictStr = ""
    confirmation_token: StrictStr = ""


class InitializationAuthorizationVerifier(Protocol):
    """Independent cryptographic/trust verifier for vault initialization authorization."""

    def verify_initialization_authorization(
        self,
        authorization: VaultInitializationAuthorization,
        *,
        plan: VaultInitializationPlan,
        now: datetime,
    ) -> bool:
        """Return True iff the authorization is cryptographically valid and bound to plan."""
        ...


def _canonical_bundle_digest(bundle: VaultStateBundle) -> str:
    payload = json.dumps(
        bundle.canonical_data_files(),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def _canonical_file_digests(bundle: VaultStateBundle) -> dict[str, str]:
    return {
        path: f"sha256:{hashlib.sha256(content.encode('utf-8')).hexdigest()}"
        for path, content in sorted(bundle.all_files().items())
    }


def _unrelated_entries_digest(unrelated_entries: Mapping[str, RemoteTreeEntry]) -> str:
    payload = [
        {
            "path": path,
            "entry_type": entry.entry_type,
            "mode": entry.mode,
            "sha": entry.sha,
        }
        for path, entry in sorted(unrelated_entries.items())
    ]
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def compute_vault_initialization_plan_digest(
    *,
    expected_owner: str,
    expected_repo: str,
    expected_repo_node_id: str,
    expected_branch: str,
    expected_qualified_ref: str,
    expected_head_sha: str,
    base_tree_sha: str,
    careeros_app_sha: str,
    initialization_now: datetime,
    initialization_run_id: str,
    canonical_file_paths: tuple[str, ...],
    canonical_manifest_digest: str,
    canonical_bundle_digest: str,
    canonical_file_digests: Mapping[str, str],
    unrelated_entries_digest: str,
    unrelated_files_count: int,
) -> str:
    """Compute deterministic sha256:-prefixed digest over all canonical plan bindings."""
    payload = {
        "operation_purpose": "runtime_vault_initialization",
        "expected_owner": expected_owner,
        "expected_repo": expected_repo,
        "expected_repo_node_id": expected_repo_node_id,
        "expected_branch": expected_branch,
        "expected_qualified_ref": expected_qualified_ref,
        "expected_head_sha": expected_head_sha,
        "base_tree_sha": base_tree_sha,
        "careeros_app_sha": careeros_app_sha,
        "expected_vault_state": "uninitialized",
        "initialization_now": initialization_now.astimezone(UTC).isoformat(),
        "initialization_run_id": initialization_run_id,
        "canonical_file_paths": list(canonical_file_paths),
        "canonical_schema_version": VAULT_SCHEMA_VERSION,
        "canonical_bundle_revision": 0,
        "canonical_manifest_digest": canonical_manifest_digest,
        "canonical_bundle_digest": canonical_bundle_digest,
        "canonical_file_digests": dict(sorted(canonical_file_digests.items())),
        "unrelated_entries_digest": unrelated_entries_digest,
        "unrelated_files_count": unrelated_files_count,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class ReadOnlyGitHubTransport:
    """Fail-closed HTTP transport wrapper forbidding any GitHub mutation request."""

    def __init__(self, inner: HttpTransport) -> None:
        self._inner = inner
        self.read_requests = 0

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
        """Execute only HTTP GET requests; reject any mutation method or request body."""
        normalized = method.strip().upper()
        if normalized != "GET" or body is not None:
            raise StorageError(
                f"Read-only qualification transport forbids mutation request: '{normalized}'."
            )
        self.read_requests += 1
        return self._inner.request(
            "GET",
            url,
            headers=headers,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )


def build_canonical_initial_bundle(*, now: datetime, run_id: str) -> VaultStateBundle:
    """Construct and readback-verify a canonical empty revision-0 `VaultStateBundle`."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise KnowledgeValidationError("Bootstrap requires timezone-aware UTC timestamp.")
    if _RUN_ID_RE.fullmatch(run_id) is None:
        raise KnowledgeValidationError("Bootstrap run_id must match '^run_[a-zA-Z0-9_-]{3,64}$'.")

    now_utc = now.astimezone(UTC)
    bundle = VaultStateBundle.empty(now=now_utc, run_id=run_id)
    files = bundle.all_files()
    validate_vault_write_paths(set(files))
    if frozenset(files) != ALLOWED_VAULT_WRITE_PATHS:
        raise StorageError("Canonical bootstrap bundle must contain the exact 6 state files.")
    if bundle.manifest.schema_version != VAULT_SCHEMA_VERSION or bundle.manifest.revision != 0:
        raise StorageError("Canonical bootstrap bundle must start at schema 1.0.0 revision 0.")
    if bundle.checkpoint.last_successful_full_reconciliation is not None:
        raise StorageError("Canonical bootstrap bundle must not set a reconciliation checkpoint.")

    k = bundle.knowledge
    if (
        k.profiles
        or k.repositories
        or k.projects
        or k.certifications
        or k.claims
        or k.approvals
        or k.evidence
    ):
        raise StorageError("Canonical bootstrap bundle must not contain fabricated career records.")

    decoded = decode_bundle_from_files(files)
    if decoded.canonical_data_files() != bundle.canonical_data_files():
        raise StorageError("Canonical bootstrap readback validation mismatch.")
    return bundle


def _inspect_local_state_dir(
    root_dir: Path,
) -> tuple[Literal["uninitialized", "initialized"], dict[str, str]]:
    if root_dir.is_symlink():
        raise StorageError("Vault root directory must not be a symlink.")
    root_resolved = root_dir.resolve()
    state_dir = root_dir / "state"
    if not state_dir.exists():
        if state_dir.is_symlink():
            raise StorageError("Vault state directory must not be a symlink.")
        return "uninitialized", {}
    if state_dir.is_symlink() or not state_dir.is_dir():
        raise StorageError("Vault state path must be a non-symlink directory.")
    try:
        state_dir.resolve().relative_to(root_resolved)
    except ValueError as exc:
        raise StorageError("Vault state directory escapes approved workspace root.") from exc

    raw_files: dict[str, str] = {}
    unexpected: list[str] = []
    for entry in sorted(state_dir.iterdir(), key=lambda p: p.name):
        rel = f"state/{entry.name}"
        if entry.is_symlink():
            raise StorageError(f"Symlink rejected inside vault state directory: '{rel}'.")
        try:
            entry.resolve().relative_to(root_resolved)
        except ValueError as exc:
            raise StorageError(f"Vault entry escapes workspace root: '{rel}'.") from exc
        if not entry.is_file() or rel not in ALLOWED_VAULT_WRITE_PATHS:
            unexpected.append(rel)
            continue
        try:
            raw_files[rel] = entry.read_text(encoding="utf-8")
        except OSError as exc:
            raise StorageError(f"Failed to read vault state file '{rel}'.") from exc

    if unexpected:
        raise StorageError(f"Unexpected managed file in vault state directory: '{unexpected[0]}'.")
    if not raw_files:
        return "uninitialized", {}
    if frozenset(raw_files) != ALLOWED_VAULT_WRITE_PATHS:
        missing = sorted(ALLOWED_VAULT_WRITE_PATHS - frozenset(raw_files))
        raise StorageError(f"Partially initialized vault detected; missing '{missing[0]}'.")
    return "initialized", raw_files


def bootstrap_local_vault(
    root_dir: Path,
    *,
    now: datetime,
    run_id: str,
    allow_existing: bool = True,
) -> VaultBootstrapReport:
    """Safely initialize an empty local vault directory without touching unrelated files."""
    canonical = build_canonical_initial_bundle(now=now, run_id=run_id)
    state, existing_raw = _inspect_local_state_dir(root_dir)
    if state == "initialized":
        existing_bundle = decode_bundle_from_files(existing_raw)
        if not allow_existing:
            raise StorageError("Vault is already initialized; overwrite is forbidden.")
        return VaultBootstrapReport(
            status="already_initialized",
            revision=existing_bundle.manifest.revision,
            revision_id=str(existing_bundle.manifest.revision),
            manifest_digest=_manifest_digest(existing_bundle.manifest),
            file_paths=tuple(sorted(ALLOWED_VAULT_WRITE_PATHS)),
            mutated=False,
            reconciliation_completed=False,
            production_publishing_enabled=False,
        )

    storage = FileVaultStorage(root_dir)
    handle = storage.commit_bundle(canonical, expected_revision="0")
    reloaded, reloaded_handle = storage.load_bundle()
    if (
        reloaded.canonical_data_files() != canonical.canonical_data_files()
        or reloaded_handle.manifest_digest != handle.manifest_digest
        or reloaded.manifest.revision != 0
    ):
        raise StorageError("Post-bootstrap local vault readback verification failed.")

    return VaultBootstrapReport(
        status="initialized",
        revision=0,
        revision_id=reloaded_handle.revision_id,
        manifest_digest=reloaded_handle.manifest_digest,
        file_paths=tuple(sorted(ALLOWED_VAULT_WRITE_PATHS)),
        mutated=True,
        reconciliation_completed=False,
        production_publishing_enabled=False,
    )


def _api_url(api_host: str, path: str, query: dict[str, str] | None = None) -> str:
    base = f"https://{api_host}{path}"
    if query:
        return f"{base}?{urllib.parse.urlencode(query)}"
    return base


def verify_remote_vault_repository(
    client: RateLimitedGitHubClient,
    *,
    policy: RemoteVaultTargetPolicy,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> RemoteVaultPreflightResult:
    """Verify remote repository identity, private visibility, branch OID, and exact tree."""
    if not policy.require_private:
        raise StorageError("Refusing vault operation: require_private cannot be disabled.")

    owner_q = urllib.parse.quote(policy.expected_owner, safe="")
    repo_q = urllib.parse.quote(policy.expected_repo, safe="")
    prefix = f"/repos/{owner_q}/{repo_q}"

    try:
        repo_obj, _ = client.get_json(_api_url(api_host, prefix))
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
        or owner_login.lower() != policy.expected_owner.lower()
        or not isinstance(repo_name, str)
        or repo_name != policy.expected_repo
    ):
        raise StorageError("Remote vault repository owner/name contradicts target policy.")
    if not isinstance(node_id, str) or not node_id:
        raise GitHubResponseError("Remote vault repository payload missing immutable node_id.")
    if policy.expected_repo_node_id is not None and node_id != policy.expected_repo_node_id:
        raise StorageError("Remote vault repository immutable node_id mismatch.")
    if is_private is not True or visibility != "private":
        raise StorageError("Refusing vault operation: target repository is not private.")

    branch_q = urllib.parse.quote(policy.expected_branch, safe="/")
    try:
        ref_obj, _ = client.get_json(_api_url(api_host, f"{prefix}/git/ref/heads/{branch_q}"))
    except GitHubNotFoundError as exc:
        raise StorageError("Target vault branch was not found.") from exc
    obj = ref_obj.get("object") if isinstance(ref_obj, dict) else None
    head_sha = obj.get("sha") if isinstance(obj, dict) else None
    if not isinstance(head_sha, str) or not is_valid_git_oid(head_sha):
        raise GitHubResponseError("Remote vault branch HEAD is not a valid 40-char Git OID.")

    commit_obj, _ = client.get_json(
        _api_url(api_host, f"{prefix}/git/commits/{urllib.parse.quote(head_sha, safe='')}")
    )
    tree_meta = commit_obj.get("tree") if isinstance(commit_obj, dict) else None
    base_tree_sha = tree_meta.get("sha") if isinstance(tree_meta, dict) else None
    if not isinstance(base_tree_sha, str) or not is_valid_git_oid(base_tree_sha):
        raise GitHubResponseError("Remote vault commit missing valid base tree SHA.")

    tree_obj, _ = client.get_json(
        _api_url(
            api_host,
            f"{prefix}/git/trees/{urllib.parse.quote(base_tree_sha, safe='')}",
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

    if not managed_files:
        vault_state: Literal["uninitialized", "initialized"] = "uninitialized"
    elif frozenset(managed_files) == ALLOWED_VAULT_WRITE_PATHS:
        vault_state = "initialized"
    else:
        missing = sorted(ALLOWED_VAULT_WRITE_PATHS - frozenset(managed_files))
        raise StorageError(f"Partially initialized remote vault; missing '{missing[0]}'.")

    return RemoteVaultPreflightResult(
        owner=owner_login,
        repo=repo_name,
        branch=policy.expected_branch,
        repo_node_id=node_id,
        visibility="private",
        head_commit_sha=head_sha,
        base_tree_sha=base_tree_sha,
        vault_state=vault_state,
        unrelated_entries=unrelated,
        unrelated_files_count=len(unrelated),
    )


def bootstrap_remote_vault_guarded(
    *,
    client: RateLimitedGitHubClient,
    policy: RemoteVaultTargetPolicy,
    now: datetime,
    run_id: str,
    expected_base_commit_sha: str,
    allow_existing: bool = True,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> VaultBootstrapReport:
    """Fail-closed remote vault bootstrap enforcing private target, CAS, and exact tree."""
    if policy.for_production:
        raise ReleaseError(
            "Production remote vault bootstrap is disabled until Phase 8 qualification.",
            code="PRODUCTION_VAULT_BOOTSTRAP_DISABLED",
        )
    if not policy.require_exact_cas and not policy.allow_simulated_rest_mutation:
        raise StorageError(
            "Remote REST vault mutation is simulation-only and requires "
            "allow_simulated_rest_mutation=True."
        )

    canonical = build_canonical_initial_bundle(now=now, run_id=run_id)
    preflight = verify_remote_vault_repository(client, policy=policy, api_host=api_host)
    if preflight.head_commit_sha != expected_base_commit_sha:
        raise StaleRevisionError(
            f"Initialization base conflict: expected '{expected_base_commit_sha}', "
            f"found '{preflight.head_commit_sha}'."
        )

    storage = GitHubVaultStorage(
        client=client,
        owner=policy.expected_owner,
        repo=policy.expected_repo,
        branch=policy.expected_branch,
        api_host=api_host,
        exact_cas=policy.require_exact_cas,
        expected_repo_node_id=policy.expected_repo_node_id,
        for_production=False,
    )
    if preflight.vault_state == "initialized":
        existing_bundle, existing_handle = storage.load_bundle()
        if not allow_existing:
            raise StorageError("Remote vault is already initialized; overwrite is forbidden.")
        return VaultBootstrapReport(
            status="already_initialized",
            revision=existing_bundle.manifest.revision,
            revision_id=existing_handle.revision_id,
            manifest_digest=existing_handle.manifest_digest,
            file_paths=tuple(sorted(ALLOWED_VAULT_WRITE_PATHS)),
            mutated=False,
            reconciliation_completed=False,
            production_publishing_enabled=False,
        )

    handle = storage.initialize_empty_vault(
        canonical,
        expected_base_commit_sha=expected_base_commit_sha,
    )
    if not is_valid_git_oid(handle.revision_id) or handle.revision_id == expected_base_commit_sha:
        raise StorageError("Remote vault initialization returned invalid or non-advancing SHA.")

    reloaded, reloaded_handle = storage.load_bundle()
    if (
        reloaded_handle.revision_id != handle.revision_id
        or reloaded_handle.manifest_digest != handle.manifest_digest
        or reloaded.canonical_data_files() != canonical.canonical_data_files()
        or reloaded.manifest.revision != 0
    ):
        raise StorageError("Post-write remote vault readback verification failed.")

    # Verify exact preservation (path, type, mode, OID) of every unrelated repository entry.
    post_preflight = verify_remote_vault_repository(client, policy=policy, api_host=api_host)
    if (
        post_preflight.head_commit_sha != handle.revision_id
        or post_preflight.vault_state != "initialized"
        or post_preflight.unrelated_entries != preflight.unrelated_entries
    ):
        raise StorageError(
            "Post-write remote vault tree verification failed: unrelated entries altered."
        )

    return VaultBootstrapReport(
        status="initialized",
        revision=0,
        revision_id=reloaded_handle.revision_id,
        manifest_digest=reloaded_handle.manifest_digest,
        file_paths=tuple(sorted(ALLOWED_VAULT_WRITE_PATHS)),
        mutated=True,
        reconciliation_completed=False,
        production_publishing_enabled=False,
    )


def qualify_private_vault_readonly(
    *,
    transport: HttpTransport,
    credential: GitHubTokenCredential,
    policy: RemoteVaultTargetPolicy,
    now: datetime,
    run_id: str,
    api_host: str = DEFAULT_GITHUB_API_HOST,
    allow_initialized: bool = True,
) -> PrivateVaultQualificationReport:
    """Execute fail-closed read-only private vault qualification without mutations."""
    if not policy.require_private:
        raise StorageError("Refusing qualification: require_private cannot be disabled.")
    if policy.expected_repo_node_id is None or not policy.expected_repo_node_id.strip():
        raise StorageError(
            "Refusing qualification: expected_repo_node_id is required for target binding."
        )

    ro_transport = ReadOnlyGitHubTransport(transport)
    client = RateLimitedGitHubClient(
        transport=ro_transport,
        credential=credential,
        allowed_host=api_host,
    )

    canonical = build_canonical_initial_bundle(now=now, run_id=run_id)
    canonical_digest = _manifest_digest(canonical.manifest)
    preflight = verify_remote_vault_repository(client, policy=policy, api_host=api_host)

    if preflight.vault_state == "initialized":
        if not allow_initialized:
            raise StorageError("Remote vault is already initialized; uninitialized state required.")
        storage = GitHubVaultStorage(
            client=client,
            owner=policy.expected_owner,
            repo=policy.expected_repo,
            branch=policy.expected_branch,
            api_host=api_host,
            exact_cas=True,
            expected_repo_node_id=policy.expected_repo_node_id,
            for_production=False,
        )
        storage.load_bundle()
        status: Literal["qualified_uninitialized", "qualified_initialized"] = (
            "qualified_initialized"
        )
    else:
        status = "qualified_uninitialized"

    return PrivateVaultQualificationReport(
        status=status,
        visibility="private",
        vault_state=preflight.vault_state,
        branch=preflight.branch,
        head_commit_sha=preflight.head_commit_sha,
        canonical_bundle_revision=0,
        canonical_manifest_digest=canonical_digest,
        canonical_file_count=6,
        unrelated_files_count=preflight.unrelated_files_count,
        read_only_enforced=True,
        mutated=False,
        production_publishing_enabled=False,
        production_scheduling_enabled=False,
    )


def prepare_vault_initialization_readonly(
    *,
    transport: HttpTransport,
    credential: GitHubTokenCredential,
    policy: RemoteVaultTargetPolicy,
    careeros_app_sha: str,
    now: datetime,
    run_id: str,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> VaultInitializationPlan:
    """Prepare an uninitialized private vault initialization plan strictly read-only."""
    if not policy.require_private:
        raise StorageError("Refusing preparation: require_private cannot be disabled.")
    if policy.expected_repo_node_id is None or not policy.expected_repo_node_id.strip():
        raise StorageError(
            "Refusing preparation: expected_repo_node_id is required for target binding."
        )
    if not is_valid_git_oid(careeros_app_sha):
        raise StorageError("Refusing preparation: careeros_app_sha must be a 40-char Git OID.")

    ro_transport = ReadOnlyGitHubTransport(transport)
    client = RateLimitedGitHubClient(
        transport=ro_transport,
        credential=credential,
        allowed_host=api_host,
    )

    now_utc = now.astimezone(UTC)
    canonical = build_canonical_initial_bundle(now=now_utc, run_id=run_id)
    preflight = verify_remote_vault_repository(client, policy=policy, api_host=api_host)
    if preflight.vault_state != "uninitialized":
        raise StorageError(
            "Refusing initialization preparation: remote vault is already initialized."
        )

    qualified_ref = f"refs/heads/{preflight.branch}"
    file_paths = tuple(sorted(ALLOWED_VAULT_WRITE_PATHS))
    manifest_dig = _manifest_digest(canonical.manifest)
    bundle_dig = _canonical_bundle_digest(canonical)
    file_digs = _canonical_file_digests(canonical)
    unrel_dig = _unrelated_entries_digest(preflight.unrelated_entries)
    plan_dig = compute_vault_initialization_plan_digest(
        expected_owner=preflight.owner,
        expected_repo=preflight.repo,
        expected_repo_node_id=preflight.repo_node_id,
        expected_branch=preflight.branch,
        expected_qualified_ref=qualified_ref,
        expected_head_sha=preflight.head_commit_sha,
        base_tree_sha=preflight.base_tree_sha,
        careeros_app_sha=careeros_app_sha,
        initialization_now=now_utc,
        initialization_run_id=run_id,
        canonical_file_paths=file_paths,
        canonical_manifest_digest=manifest_dig,
        canonical_bundle_digest=bundle_dig,
        canonical_file_digests=file_digs,
        unrelated_entries_digest=unrel_dig,
        unrelated_files_count=preflight.unrelated_files_count,
    )

    return VaultInitializationPlan(
        expected_owner=preflight.owner,
        expected_repo=preflight.repo,
        expected_repo_node_id=preflight.repo_node_id,
        expected_branch=preflight.branch,
        expected_qualified_ref=qualified_ref,
        expected_head_sha=preflight.head_commit_sha,
        base_tree_sha=preflight.base_tree_sha,
        careeros_app_sha=careeros_app_sha,
        initialization_now=now_utc,
        initialization_run_id=run_id,
        canonical_file_paths=file_paths,
        canonical_manifest_digest=manifest_dig,
        canonical_bundle_digest=bundle_dig,
        canonical_file_digests=file_digs,
        unrelated_entries_digest=unrel_dig,
        plan_digest=plan_dig,
        unrelated_files_count=preflight.unrelated_files_count,
    )


def validate_vault_initialization_plan(
    plan: VaultInitializationPlan,
    *,
    policy: RemoteVaultTargetPolicy,
    expected_careeros_app_sha: str | None = None,
    expected_head_sha: str | None = None,
) -> VaultStateBundle:
    """Revalidate plan schema, policy bindings, Git OIDs, and canonical bundle integrity."""
    try:
        validated = VaultInitializationPlan.model_validate(
            plan.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError) as exc:
        raise ReleaseError(
            "Invalid vault initialization plan payload.",
            code="INVALID_VAULT_INIT_PLAN",
        ) from exc

    if not policy.require_private:
        raise ReleaseError(
            "Trusted vault initialization requires require_private=True.",
            code="VAULT_INIT_POLICY_PRIVATE_REQUIRED",
        )
    if not policy.require_exact_cas or policy.allow_simulated_rest_mutation:
        raise ReleaseError(
            "Trusted vault initialization requires exact-CAS without REST mutation fallback.",
            code="VAULT_INIT_POLICY_CAS_REQUIRED",
        )
    if policy.expected_repo_node_id is None or not policy.expected_repo_node_id.strip():
        raise ReleaseError(
            "Trusted vault initialization requires expected_repo_node_id.",
            code="VAULT_INIT_POLICY_NODE_REQUIRED",
        )
    if not is_valid_git_oid(validated.expected_head_sha):
        raise ReleaseError(
            "Vault initialization plan expected_head_sha must be a valid 40-char Git OID.",
            code="INVALID_VAULT_INIT_PLAN_OID",
        )
    if not is_valid_git_oid(validated.base_tree_sha):
        raise ReleaseError(
            "Vault initialization plan base_tree_sha must be a valid 40-char Git OID.",
            code="INVALID_VAULT_INIT_PLAN_OID",
        )
    if not is_valid_git_oid(validated.careeros_app_sha):
        raise ReleaseError(
            "Vault initialization plan careeros_app_sha must be a valid 40-char Git OID.",
            code="INVALID_VAULT_INIT_PLAN_OID",
        )
    if validated.expected_qualified_ref != f"refs/heads/{validated.expected_branch}":
        raise ReleaseError(
            "Vault initialization plan qualified ref contradicts expected_branch.",
            code="VAULT_INIT_TARGET_MISMATCH",
        )
    if (
        validated.expected_owner.lower() != policy.expected_owner.lower()
        or validated.expected_repo != policy.expected_repo
        or validated.expected_repo_node_id != policy.expected_repo_node_id
        or validated.expected_branch != policy.expected_branch
    ):
        raise ReleaseError(
            "Vault initialization plan does not match trusted execution policy.",
            code="VAULT_INIT_POLICY_MISMATCH",
        )
    if expected_careeros_app_sha is not None and (
        not is_valid_git_oid(expected_careeros_app_sha)
        or validated.careeros_app_sha != expected_careeros_app_sha
    ):
        raise ReleaseError(
            "Vault initialization plan application revision contradicts trusted revision.",
            code="VAULT_INIT_POLICY_MISMATCH",
        )
    if expected_head_sha is not None and validated.expected_head_sha != expected_head_sha:
        raise ReleaseError(
            "Vault initialization plan HEAD contradicts expected HEAD.",
            code="VAULT_INIT_POLICY_MISMATCH",
        )

    if frozenset(validated.canonical_file_paths) != ALLOWED_VAULT_WRITE_PATHS:
        raise ReleaseError(
            "Vault initialization plan file inventory is invalid.",
            code="VAULT_INIT_BUNDLE_MISMATCH",
        )
    reconstructed = build_canonical_initial_bundle(
        now=validated.initialization_now,
        run_id=validated.initialization_run_id,
    )
    if (
        _manifest_digest(reconstructed.manifest) != validated.canonical_manifest_digest
        or _canonical_bundle_digest(reconstructed) != validated.canonical_bundle_digest
        or _canonical_file_digests(reconstructed) != dict(validated.canonical_file_digests)
    ):
        raise ReleaseError(
            "Vault initialization plan digests contradict reconstructed canonical bundle.",
            code="VAULT_INIT_BUNDLE_MISMATCH",
        )
    expected_plan_digest = compute_vault_initialization_plan_digest(
        expected_owner=validated.expected_owner,
        expected_repo=validated.expected_repo,
        expected_repo_node_id=validated.expected_repo_node_id,
        expected_branch=validated.expected_branch,
        expected_qualified_ref=validated.expected_qualified_ref,
        expected_head_sha=validated.expected_head_sha,
        base_tree_sha=validated.base_tree_sha,
        careeros_app_sha=validated.careeros_app_sha,
        initialization_now=validated.initialization_now,
        initialization_run_id=validated.initialization_run_id,
        canonical_file_paths=validated.canonical_file_paths,
        canonical_manifest_digest=validated.canonical_manifest_digest,
        canonical_bundle_digest=validated.canonical_bundle_digest,
        canonical_file_digests=validated.canonical_file_digests,
        unrelated_entries_digest=validated.unrelated_entries_digest,
        unrelated_files_count=validated.unrelated_files_count,
    )
    if expected_plan_digest != validated.plan_digest:
        raise ReleaseError(
            "Vault initialization plan digest verification failed.",
            code="VAULT_INIT_PLAN_DIGEST_MISMATCH",
        )
    return reconstructed


def verify_vault_initialization_authorization(
    *,
    plan: VaultInitializationPlan,
    authorization: VaultInitializationAuthorization | None,
    verifier: InitializationAuthorizationVerifier | None,
    policy: RemoteVaultTargetPolicy,
    verified_now: datetime,
    expected_careeros_app_sha: str | None = None,
    expected_head_sha: str | None = None,
    max_lifetime_seconds: int = MAX_VAULT_INIT_LIFETIME_SECONDS,
    max_clock_skew_seconds: int = DEFAULT_VAULT_INIT_CLOCK_SKEW_SECONDS,
) -> None:
    """Verify independent initialization authorization and enforce production lockout."""
    if verified_now.tzinfo is None or verified_now.utcoffset() is None:
        raise ReleaseError(
            "Authorization verification requires timezone-aware UTC timestamp.",
            code="INVALID_VERIFICATION_CLOCK",
        )
    if max_lifetime_seconds < 1 or max_lifetime_seconds > MAX_VAULT_INIT_LIFETIME_SECONDS:
        raise ValueError("max_lifetime_seconds out of permitted bounds.")
    if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_VAULT_INIT_CLOCK_SKEW_SECONDS:
        raise ValueError("max_clock_skew_seconds out of permitted bounds.")

    validate_vault_initialization_plan(
        plan,
        policy=policy,
        expected_careeros_app_sha=expected_careeros_app_sha,
        expected_head_sha=expected_head_sha,
    )

    if authorization is None:
        raise ReleaseError(
            "Missing vault initialization authorization.",
            code="MISSING_VAULT_INIT_AUTHORIZATION",
        )
    if authorization.operation_purpose != "runtime_vault_initialization":
        raise ReleaseError(
            "Invalid vault initialization authorization purpose.",
            code="INVALID_VAULT_INIT_PURPOSE",
        )
    if authorization.issued_at.tzinfo is None or authorization.expires_at.tzinfo is None:
        raise ReleaseError(
            "Vault initialization authorization timestamps must be timezone-aware.",
            code="INVALID_VAULT_INIT_TIMESTAMPS",
        )
    now_utc = verified_now.astimezone(UTC)
    issued_utc = authorization.issued_at.astimezone(UTC)
    expires_utc = authorization.expires_at.astimezone(UTC)
    if issued_utc > now_utc + timedelta(seconds=max_clock_skew_seconds):
        raise ReleaseError(
            "Vault initialization authorization issued_at is in the future.",
            code="FUTURE_VAULT_INIT_AUTHORIZATION",
        )
    if expires_utc <= issued_utc or expires_utc <= now_utc:
        raise ReleaseError(
            "Vault initialization authorization has expired.",
            code="EXPIRED_VAULT_INIT_AUTHORIZATION",
        )
    if expires_utc - issued_utc > timedelta(seconds=max_lifetime_seconds):
        raise ReleaseError(
            "Vault initialization authorization lifetime exceeds permitted bound.",
            code="EXCESSIVE_VAULT_INIT_LIFETIME",
        )
    if (
        authorization.owner_scope.lower() != plan.expected_owner.lower()
        or authorization.expected_owner.lower() != plan.expected_owner.lower()
        or authorization.expected_repo != plan.expected_repo
        or authorization.expected_repo_node_id != plan.expected_repo_node_id
        or authorization.expected_branch != plan.expected_branch
        or authorization.expected_head_sha != plan.expected_head_sha
        or authorization.careeros_app_sha != plan.careeros_app_sha
    ):
        raise ReleaseError(
            "Vault initialization authorization does not match prepared target or revisions.",
            code="VAULT_INIT_TARGET_MISMATCH",
        )
    if authorization.canonical_bundle_digest != plan.canonical_bundle_digest:
        raise ReleaseError(
            "Vault initialization authorization digest contradicts canonical bundle.",
            code="VAULT_INIT_DIGEST_MISMATCH",
        )
    if authorization.plan_digest is None or authorization.plan_digest != plan.plan_digest:
        raise ReleaseError(
            "Vault initialization authorization missing or mismatched plan_digest.",
            code="VAULT_INIT_DIGEST_MISMATCH",
        )
    if authorization.confirmation_token != EXPECTED_VAULT_INIT_CONFIRMATION:
        raise ReleaseError(
            "Vault initialization authorization missing valid confirmation token.",
            code="INVALID_VAULT_INIT_CONFIRMATION",
        )
    if verifier is None or not verifier.verify_initialization_authorization(
        authorization,
        plan=plan,
        now=now_utc,
    ):
        raise ReleaseError(
            "Vault initialization requires an independently verified authorization receipt.",
            code="UNVERIFIED_VAULT_INIT_RECEIPT",
        )
    if policy.for_production:
        raise ReleaseError(
            "Production remote vault bootstrap is disabled until Phase 8 qualification.",
            code="PRODUCTION_VAULT_BOOTSTRAP_DISABLED",
        )


def qualify_pre_activation_readonly(
    *,
    transport: HttpTransport,
    credential: GitHubTokenCredential,
    policy: RemoteVaultTargetPolicy,
    careeros_app_sha: str,
    now: datetime,
    run_id: str,
    cost_readiness_status: Literal[
        "verified_current",
        "historical_only_recheck_required",
        "pending",
    ] = "pending",
    require_uninitialized: bool = True,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> PreActivationQualificationReport:
    """Consolidate read-only pre-activation qualification without mutating remote state."""
    if not policy.require_private:
        raise StorageError("Refusing qualification: require_private cannot be disabled.")
    if policy.expected_repo_node_id is None or not policy.expected_repo_node_id.strip():
        raise StorageError(
            "Refusing qualification: expected_repo_node_id is required for target binding."
        )
    if not is_valid_git_oid(careeros_app_sha):
        raise StorageError("Refusing qualification: careeros_app_sha must be a 40-char Git OID.")

    ro_client = RateLimitedGitHubClient(
        transport=ReadOnlyGitHubTransport(transport),
        credential=credential,
        allowed_host=api_host,
    )
    canonical = build_canonical_initial_bundle(now=now, run_id=run_id)
    preflight = verify_remote_vault_repository(ro_client, policy=policy, api_host=api_host)
    if preflight.vault_state == "initialized":
        GitHubVaultStorage(
            client=ro_client,
            owner=policy.expected_owner,
            repo=policy.expected_repo,
            branch=policy.expected_branch,
            api_host=api_host,
            exact_cas=True,
            expected_repo_node_id=policy.expected_repo_node_id,
            for_production=False,
        ).load_bundle()
        if require_uninitialized:
            raise StorageError(
                "Pre-activation qualification failed: remote vault is already initialized."
            )
        status: Literal["qualified_uninitialized", "already_initialized"] = "already_initialized"
    else:
        status = "qualified_uninitialized"

    return PreActivationQualificationReport(
        status=status,
        visibility="private",
        vault_state=preflight.vault_state,
        branch=preflight.branch,
        head_commit_sha=preflight.head_commit_sha,
        careeros_app_sha=careeros_app_sha,
        canonical_manifest_digest=_manifest_digest(canonical.manifest),
        canonical_bundle_digest=_canonical_bundle_digest(canonical),
        canonical_file_digests=_canonical_file_digests(canonical),
        unrelated_files_count=preflight.unrelated_files_count,
        cost_readiness_status=cost_readiness_status,
    )

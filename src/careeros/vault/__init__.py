"""Career Vault storage contracts, GitHub adapter, SQLite index, and orchestrator."""

from careeros.vault.bootstrap import (
    RemoteTreeEntry,
    RemoteVaultPreflightResult,
    RemoteVaultTargetPolicy,
    VaultBootstrapReport,
    bootstrap_local_vault,
    bootstrap_remote_vault_guarded,
    build_canonical_initial_bundle,
    verify_remote_vault_repository,
)
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.materializer import materialize_collection_into_knowledge
from careeros.vault.models import (
    ALLOWED_VAULT_WRITE_PATHS,
    VAULT_CERTIFICATES_RAW_PREFIX,
    VAULT_PATH_CHECKPOINT,
    VAULT_PATH_CONTINUATION,
    VAULT_PATH_EXECUTION_STATE,
    VAULT_PATH_KNOWLEDGE,
    VAULT_PATH_MANIFEST,
    VAULT_PATH_SYNC_STATE,
    VAULT_SCHEMA_VERSION,
    ExecutionStateRecord,
    VaultRevisionHandle,
    VaultStateBundle,
    VaultStateManifest,
)
from careeros.vault.orchestrator import CollectionCycleSummary, run_vault_collection_cycle
from careeros.vault.sqlite_index import EphemeralSQLiteIndex
from careeros.vault.store import (
    FileVaultStorage,
    InMemoryVaultStorage,
    VaultStorage,
    validate_vault_write_paths,
)

__all__ = [
    "ALLOWED_VAULT_WRITE_PATHS",
    "CollectionCycleSummary",
    "EphemeralSQLiteIndex",
    "ExecutionStateRecord",
    "FileVaultStorage",
    "GitHubVaultStorage",
    "InMemoryVaultStorage",
    "RemoteTreeEntry",
    "RemoteVaultPreflightResult",
    "RemoteVaultTargetPolicy",
    "VaultBootstrapReport",
    "bootstrap_local_vault",
    "bootstrap_remote_vault_guarded",
    "build_canonical_initial_bundle",
    "materialize_collection_into_knowledge",
    "VAULT_CERTIFICATES_RAW_PREFIX",
    "VAULT_PATH_CHECKPOINT",
    "VAULT_PATH_CONTINUATION",
    "VAULT_PATH_EXECUTION_STATE",
    "VAULT_PATH_KNOWLEDGE",
    "VAULT_PATH_MANIFEST",
    "VAULT_PATH_SYNC_STATE",
    "VAULT_SCHEMA_VERSION",
    "VaultRevisionHandle",
    "VaultStateBundle",
    "VaultStateManifest",
    "VaultStorage",
    "run_vault_collection_cycle",
    "validate_vault_write_paths",
    "verify_remote_vault_repository",
]

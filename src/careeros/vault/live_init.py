"""Dedicated one-time live private vault initialization boundary (`Phase 8`, `017-C5`).

Enforces platform-backed owner authorization (`PlatformWorkflowRunEvidence` +
`OwnerLiveInitApproval`), read-only authoritative preflight, zero automatic
mutation retries (`max_retries=0`), exact-CAS GraphQL `updateRefs` (`force: false`),
and independent post-write readback verification.

Production live initialization remains disabled by default (`allow_live_execution=False`).
"""

from __future__ import annotations

import os
import urllib.parse
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Final, Literal

from pydantic import Field, StrictBool, StrictInt

from careeros.collectors.models import GitHubTokenCredential
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    HttpTransport,
    RateLimitedGitHubClient,
    UrllibGitHubTransport,
)
from careeros.errors import GitHubResponseError, ReleaseError, StaleRevisionError, StorageError
from careeros.git_oid import is_valid_git_oid
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.vault.bootstrap import (
    DEFAULT_VAULT_INIT_CLOCK_SKEW_SECONDS,
    MAX_VAULT_INIT_CLOCK_SKEW_SECONDS,
    MAX_VAULT_INIT_LIFETIME_SECONDS,
    ReadOnlyGitHubTransport,
    RemoteVaultTargetPolicy,
    VaultInitializationPlan,
    _canonical_bundle_digest,
    _canonical_file_digests,
    _unrelated_entries_digest,
    build_canonical_initial_bundle,
    prepare_vault_initialization_readonly,
    validate_vault_initialization_plan,
    verify_remote_vault_repository,
)
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.models import ALLOWED_VAULT_WRITE_PATHS, VAULT_SCHEMA_VERSION
from careeros.vault.store import _manifest_digest

LIVE_VAULT_INIT_CONFIRMATION: Final[str] = "CONFIRM_LIVE_CAREER_VAULT_INIT_PLAN"
_ACTIVE_RUN_STATUSES: Final[frozenset[str]] = frozenset({"queued", "in_progress"})


class LiveVaultInitPolicy(StrictBaseModel):
    """Trusted target and activation policy for one-time live vault initialization."""

    expected_owner: NonEmptyStr = Field(max_length=128)
    expected_owner_account_id: StrictInt = Field(gt=0)
    expected_repo: NonEmptyStr = Field(max_length=128)
    expected_repo_node_id: NonEmptyStr = Field(max_length=128)
    expected_branch: NonEmptyStr = Field(default="main", max_length=128)
    expected_workflow_path: NonEmptyStr = Field(
        default=".github/workflows/vault-live-initialize.yml",
        max_length=256,
    )
    expected_workflow_sha: NonEmptyStr = Field(max_length=64)
    expected_careeros_app_sha: NonEmptyStr = Field(max_length=64)
    require_private: Literal[True] = True
    require_exact_cas: Literal[True] = True
    allow_live_execution: StrictBool = False


class PlatformWorkflowRunEvidence(StrictBaseModel):
    """Authoritative GitHub Actions run & repository evidence (fetched read-only)."""

    run_id: StrictInt = Field(gt=0)
    run_attempt: StrictInt = Field(ge=1)
    event: NonEmptyStr = Field(max_length=64)
    workflow_path: NonEmptyStr = Field(max_length=256)
    workflow_head_sha: NonEmptyStr = Field(max_length=64)
    actor_login: NonEmptyStr = Field(max_length=128)
    triggering_actor_login: NonEmptyStr = Field(max_length=128)
    owner_account_id: StrictInt = Field(gt=0)
    repo_node_id: NonEmptyStr = Field(max_length=128)
    target_branch: NonEmptyStr = Field(max_length=128)
    head_sha: NonEmptyStr = Field(max_length=64)
    status: NonEmptyStr = Field(max_length=32)


class OwnerLiveInitApproval(StrictBaseModel):
    """Explicit owner approval bound to an exact reviewed initialization plan."""

    approval_id: NonEmptyStr = Field(max_length=128)
    approved_plan_digest: Sha256Digest
    approved_base_head_sha: NonEmptyStr = Field(max_length=64)
    approved_careeros_app_sha: NonEmptyStr = Field(max_length=64)
    confirmation_token: NonEmptyStr = Field(max_length=128)
    cost_recheck_verified: StrictBool = False
    issued_at: UtcDatetime
    expires_at: UtcDatetime
    evidence_classification: Literal["production", "hosted_ci", "synthetic"] = "production"


class LiveVaultInitializationResult(StrictBaseModel):
    """Sanitized outcome of controlled one-time live vault initialization."""

    status: Literal["initialized"] = "initialized"
    schema_version: Literal["1.0.0"] = "1.0.0"
    revision: Literal[0] = 0
    revision_id: Annotated[NonEmptyStr, Field(max_length=64)]
    manifest_digest: Sha256Digest
    canonical_bundle_digest: Sha256Digest
    plan_digest: Sha256Digest
    unrelated_entries_digest: Sha256Digest
    unrelated_files_count: StrictInt = Field(ge=0)
    mutated: Literal[True] = True
    readback_verified: Literal[True] = True
    cost_verification_source: Literal["owner_attestation_only"] = "owner_attestation_only"
    production_publishing_enabled: Literal[False] = False
    production_scheduling_enabled: Literal[False] = False


def fetch_platform_workflow_run_evidence(
    *,
    transport: HttpTransport,
    credential: GitHubTokenCredential,
    owner: str,
    repo: str,
    run_id: int,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> PlatformWorkflowRunEvidence:
    """Fetch authoritative GitHub repository and workflow-run metadata read-only."""
    if run_id < 1:
        raise ReleaseError("Workflow run_id must be a positive integer.", code="INVALID_RUN_ID")
    ro_client = RateLimitedGitHubClient(
        transport=ReadOnlyGitHubTransport(transport),
        credential=credential,
        allowed_host=api_host,
    )
    owner_q = urllib.parse.quote(owner, safe="")
    repo_q = urllib.parse.quote(repo, safe="")
    repo_obj, _ = ro_client.get_json(f"https://{api_host}/repos/{owner_q}/{repo_q}")
    run_obj, _ = ro_client.get_json(
        f"https://{api_host}/repos/{owner_q}/{repo_q}/actions/runs/{run_id}"
    )
    if not isinstance(repo_obj, dict) or not isinstance(run_obj, dict):
        raise GitHubResponseError("GitHub repository or workflow-run response must be JSON object.")
    if repo_obj.get("private") is not True:
        raise GitHubResponseError("GitHub repository payload must confirm private visibility.")

    owner_obj = repo_obj.get("owner")
    owner_id = owner_obj.get("id") if isinstance(owner_obj, dict) else None
    repo_owner_login = owner_obj.get("login") if isinstance(owner_obj, dict) else None
    node_id = repo_obj.get("node_id")
    actor_obj = run_obj.get("actor")
    trig_obj = run_obj.get("triggering_actor")
    actor_login = actor_obj.get("login") if isinstance(actor_obj, dict) else None
    trig_login = trig_obj.get("login") if isinstance(trig_obj, dict) else None

    returned_run_id = run_obj.get("id")
    run_attempt = run_obj.get("run_attempt")
    event = run_obj.get("event")
    path = run_obj.get("path")
    head_sha = run_obj.get("head_sha")
    head_branch = run_obj.get("head_branch")
    status = run_obj.get("status")

    if (
        isinstance(owner_id, bool)
        or not isinstance(owner_id, int)
        or not isinstance(repo_owner_login, str)
        or repo_owner_login.lower() != owner.lower()
        or not isinstance(node_id, str)
        or isinstance(returned_run_id, bool)
        or not isinstance(returned_run_id, int)
        or returned_run_id != run_id
        or isinstance(run_attempt, bool)
        or not isinstance(run_attempt, int)
        or not isinstance(event, str)
        or not isinstance(path, str)
        or not isinstance(head_sha, str)
        or not isinstance(actor_login, str)
        or not isinstance(trig_login, str)
        or not isinstance(head_branch, str)
        or not isinstance(status, str)
    ):
        raise GitHubResponseError("GitHub workflow-run payload missing or invalid required fields.")

    return PlatformWorkflowRunEvidence(
        run_id=run_id,
        run_attempt=run_attempt,
        event=event,
        workflow_path=path,
        workflow_head_sha=head_sha,
        actor_login=actor_login,
        triggering_actor_login=trig_login,
        owner_account_id=owner_id,
        repo_node_id=node_id,
        target_branch=head_branch,
        head_sha=head_sha,
        status=status,
    )


def verify_live_vault_init_authorization(
    *,
    policy: LiveVaultInitPolicy,
    plan: VaultInitializationPlan,
    approval: OwnerLiveInitApproval | None,
    platform_evidence: PlatformWorkflowRunEvidence | None,
    verified_now: datetime,
    max_lifetime_seconds: int = MAX_VAULT_INIT_LIFETIME_SECONDS,
    max_clock_skew_seconds: int = DEFAULT_VAULT_INIT_CLOCK_SKEW_SECONDS,
) -> None:
    """Validate platform-backed owner authorization and enforce live activation lockout."""
    if not policy.allow_live_execution:
        raise ReleaseError(
            "Live private vault initialization is disabled until reviewed activation.",
            code="PRODUCTION_LIVE_VAULT_INIT_DISABLED",
        )
    if verified_now.tzinfo is None or verified_now.utcoffset() is None:
        raise ReleaseError(
            "Live authorization requires timezone-aware UTC timestamp.",
            code="INVALID_VERIFICATION_CLOCK",
        )
    if max_lifetime_seconds < 1 or max_lifetime_seconds > MAX_VAULT_INIT_LIFETIME_SECONDS:
        raise ValueError("max_lifetime_seconds out of permitted bounds.")
    if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_VAULT_INIT_CLOCK_SKEW_SECONDS:
        raise ValueError("max_clock_skew_seconds out of permitted bounds.")
    if not is_valid_git_oid(policy.expected_workflow_sha):
        raise ReleaseError(
            "Live initialization policy expected_workflow_sha must be a 40-char Git OID.",
            code="INVALID_WORKFLOW_REVISION",
        )

    target_policy = RemoteVaultTargetPolicy(
        expected_owner=policy.expected_owner,
        expected_repo=policy.expected_repo,
        expected_branch=policy.expected_branch,
        expected_repo_node_id=policy.expected_repo_node_id,
        require_private=True,
        require_exact_cas=True,
        allow_simulated_rest_mutation=False,
        for_production=True,
    )
    validate_vault_initialization_plan(
        plan,
        policy=target_policy,
        expected_careeros_app_sha=policy.expected_careeros_app_sha,
    )

    if approval is None:
        raise ReleaseError(
            "Missing owner live initialization approval.",
            code="MISSING_LIVE_INIT_APPROVAL",
        )
    if approval.evidence_classification == "synthetic":
        raise ReleaseError(
            "Synthetic authorization evidence cannot authorize live vault initialization.",
            code="SYNTHETIC_AUTH_FORBIDDEN_IN_LIVE_INIT",
        )
    if not approval.cost_recheck_verified:
        raise ReleaseError(
            "Fresh zero-cost billing recheck is required before live vault initialization.",
            code="COST_READINESS_UNVERIFIED",
        )
    if approval.confirmation_token != LIVE_VAULT_INIT_CONFIRMATION:
        raise ReleaseError(
            "Invalid live vault initialization confirmation token.",
            code="INVALID_VAULT_INIT_CONFIRMATION",
        )

    now_utc = verified_now.astimezone(UTC)
    issued_utc = approval.issued_at.astimezone(UTC)
    expires_utc = approval.expires_at.astimezone(UTC)
    if issued_utc > now_utc + timedelta(seconds=max_clock_skew_seconds):
        raise ReleaseError(
            "Live initialization approval issued_at is in the future.",
            code="FUTURE_VAULT_INIT_AUTHORIZATION",
        )
    if expires_utc <= issued_utc or expires_utc <= now_utc:
        raise ReleaseError(
            "Live initialization approval has expired.",
            code="EXPIRED_VAULT_INIT_AUTHORIZATION",
        )
    if expires_utc - issued_utc > timedelta(seconds=max_lifetime_seconds):
        raise ReleaseError(
            "Live initialization approval lifetime exceeds permitted bound.",
            code="EXCESSIVE_VAULT_INIT_LIFETIME",
        )
    if (
        approval.approved_plan_digest != plan.plan_digest
        or approval.approved_base_head_sha != plan.expected_head_sha
        or approval.approved_careeros_app_sha != plan.careeros_app_sha
    ):
        raise ReleaseError(
            "Owner approval does not match reviewed canonical initialization plan.",
            code="VAULT_INIT_PLAN_MISMATCH",
        )

    if platform_evidence is None:
        raise ReleaseError(
            "Missing authoritative platform workflow-run evidence.",
            code="MISSING_PLATFORM_EVIDENCE",
        )
    if platform_evidence.run_attempt != 1:
        raise ReleaseError(
            "Workflow re-run attempts are forbidden for live vault initialization.",
            code="RERUN_NOT_ALLOWED",
        )
    if platform_evidence.event != "workflow_dispatch":
        raise ReleaseError(
            "Live vault initialization requires manual workflow_dispatch trigger.",
            code="UNEXPECTED_TRIGGER_TYPE",
        )
    if platform_evidence.status not in _ACTIVE_RUN_STATUSES:
        raise ReleaseError(
            "Platform workflow run is not in an active queued/in_progress state.",
            code="INACTIVE_WORKFLOW_RUN",
        )
    if platform_evidence.workflow_path != policy.expected_workflow_path:
        raise ReleaseError(
            "Workflow path does not match approved live initialization workflow.",
            code="WORKFLOW_PATH_MISMATCH",
        )
    if platform_evidence.workflow_head_sha != policy.expected_workflow_sha:
        raise ReleaseError(
            "Workflow revision does not match approved workflow SHA.",
            code="WORKFLOW_REVISION_MISMATCH",
        )
    if (
        platform_evidence.actor_login.lower() != policy.expected_owner.lower()
        or platform_evidence.triggering_actor_login.lower() != policy.expected_owner.lower()
    ):
        raise ReleaseError(
            "Workflow actor does not match authorized repository owner.",
            code="UNAUTHORIZED_ACTOR",
        )
    if platform_evidence.owner_account_id != policy.expected_owner_account_id:
        raise ReleaseError(
            "Repository owner account ID mismatch.",
            code="OWNER_ACCOUNT_ID_MISMATCH",
        )
    if platform_evidence.repo_node_id != policy.expected_repo_node_id:
        raise ReleaseError(
            "Repository immutable node ID mismatch.",
            code="REPO_NODE_ID_MISMATCH",
        )
    if (
        platform_evidence.target_branch != policy.expected_branch
        or platform_evidence.head_sha != plan.expected_head_sha
    ):
        raise ReleaseError(
            "Platform branch or HEAD contradicts reviewed initialization plan.",
            code="PLATFORM_HEAD_MISMATCH",
        )


def execute_live_vault_initialization(
    *,
    transport: HttpTransport,
    credential: GitHubTokenCredential,
    policy: LiveVaultInitPolicy,
    plan: VaultInitializationPlan,
    approval: OwnerLiveInitApproval | None,
    run_id: int,
    now_fn: Callable[[], datetime],
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> LiveVaultInitializationResult:
    """Execute one-time live vault initialization (disabled by default until activation)."""
    if not policy.allow_live_execution:
        raise ReleaseError(
            "Live private vault initialization is disabled until reviewed activation.",
            code="PRODUCTION_LIVE_VAULT_INIT_DISABLED",
        )

    target_policy = RemoteVaultTargetPolicy(
        expected_owner=policy.expected_owner,
        expected_repo=policy.expected_repo,
        expected_branch=policy.expected_branch,
        expected_repo_node_id=policy.expected_repo_node_id,
        require_private=True,
        require_exact_cas=True,
        allow_simulated_rest_mutation=False,
        for_production=True,
    )

    # STEP A — Read-only authoritative preflight
    ro_client = RateLimitedGitHubClient(
        transport=ReadOnlyGitHubTransport(transport),
        credential=credential,
        allowed_host=api_host,
    )
    preflight = verify_remote_vault_repository(ro_client, policy=target_policy, api_host=api_host)
    if preflight.vault_state != "uninitialized":
        raise StorageError(
            "Cannot initialize vault: remote repository is already initialized and "
            "authoritative durable replay provenance is unavailable."
        )
    if preflight.head_commit_sha != plan.expected_head_sha:
        raise StaleRevisionError(
            f"Initialization HEAD changed since plan review: expected '{plan.expected_head_sha}', "
            f"found '{preflight.head_commit_sha}'."
        )
    if (
        preflight.base_tree_sha != plan.base_tree_sha
        or _unrelated_entries_digest(preflight.unrelated_entries) != plan.unrelated_entries_digest
    ):
        raise StorageError("Baseline tree or unrelated entries changed since plan review.")

    canonical = build_canonical_initial_bundle(
        now=plan.initialization_now,
        run_id=plan.initialization_run_id,
    )
    platform_evidence = fetch_platform_workflow_run_evidence(
        transport=transport,
        credential=credential,
        owner=policy.expected_owner,
        repo=policy.expected_repo,
        run_id=run_id,
        api_host=api_host,
    )

    # STEP B — Independent authorization revalidation immediately before first mutation
    verify_live_vault_init_authorization(
        policy=policy,
        plan=plan,
        approval=approval,
        platform_evidence=platform_evidence,
        verified_now=now_fn(),
    )

    # STEP C & STEP D — Single-commit preparation + GraphQL exact-CAS updateRefs (zero retries)
    rw_client = RateLimitedGitHubClient(
        transport=transport,
        credential=credential,
        allowed_host=api_host,
        max_retries=0,
    )
    storage = GitHubVaultStorage(
        client=rw_client,
        owner=policy.expected_owner,
        repo=policy.expected_repo,
        branch=policy.expected_branch,
        api_host=api_host,
        exact_cas=True,
        expected_repo_node_id=policy.expected_repo_node_id,
        for_production=False,
    )
    handle = storage.initialize_empty_vault(
        canonical,
        expected_base_commit_sha=plan.expected_head_sha,
    )
    if not is_valid_git_oid(handle.revision_id) or handle.revision_id == plan.expected_head_sha:
        raise StorageError("Live initialization returned invalid or non-advancing commit SHA.")

    # STEP E — Independent read-only post-write verification
    post_preflight = verify_remote_vault_repository(
        ro_client,
        policy=target_policy,
        api_host=api_host,
    )
    storage_ro = GitHubVaultStorage(
        client=ro_client,
        owner=policy.expected_owner,
        repo=policy.expected_repo,
        branch=policy.expected_branch,
        api_host=api_host,
        exact_cas=True,
        expected_repo_node_id=policy.expected_repo_node_id,
        for_production=True,
    )
    post_bundle, post_handle = storage_ro.load_bundle()
    k = post_bundle.knowledge
    if (
        post_preflight.head_commit_sha != handle.revision_id
        or post_preflight.vault_state != "initialized"
        or post_preflight.unrelated_entries != preflight.unrelated_entries
        or post_bundle.manifest.schema_version != VAULT_SCHEMA_VERSION
        or post_bundle.manifest.revision != 0
        or post_bundle.checkpoint.last_successful_full_reconciliation is not None
        or _manifest_digest(post_bundle.manifest) != plan.canonical_manifest_digest
        or _canonical_bundle_digest(post_bundle) != plan.canonical_bundle_digest
        or _canonical_file_digests(post_bundle) != dict(plan.canonical_file_digests)
        or frozenset(post_bundle.all_files()) != ALLOWED_VAULT_WRITE_PATHS
        or k.profiles
        or k.repositories
        or k.projects
        or k.certifications
        or k.claims
        or k.approvals
        or k.evidence
    ):
        raise StorageError("Independent post-write live vault verification failed.")

    return LiveVaultInitializationResult(
        revision_id=post_handle.revision_id,
        manifest_digest=post_handle.manifest_digest,
        canonical_bundle_digest=plan.canonical_bundle_digest,
        plan_digest=plan.plan_digest,
        unrelated_entries_digest=plan.unrelated_entries_digest,
        unrelated_files_count=post_preflight.unrelated_files_count,
    )


def reconstruct_and_verify_frozen_plan(
    *,
    transport: HttpTransport,
    credential: GitHubTokenCredential,
    policy: LiveVaultInitPolicy,
    careeros_app_sha: str,
    fixed_now: datetime,
    fixed_run_id: str,
    approved_plan_digest: str,
    approved_base_head_sha: str,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> VaultInitializationPlan:
    """Reconstruct frozen initialization plan and require exact digest/HEAD equality."""
    if fixed_now.tzinfo is None or fixed_now.utcoffset() is None:
        raise ReleaseError(
            "Frozen plan reconstruction requires timezone-aware UTC timestamp.",
            code="INVALID_VAULT_INIT_TIMESTAMP",
        )
    if not fixed_run_id.strip():
        raise ReleaseError(
            "Frozen plan reconstruction requires non-empty fixed_run_id.",
            code="INVALID_VAULT_INIT_RUN_ID",
        )
    if (
        not is_valid_git_oid(careeros_app_sha)
        or careeros_app_sha != policy.expected_careeros_app_sha
    ):
        raise ReleaseError(
            "Frozen plan careeros_app_sha must match approved policy OID.",
            code="VAULT_INIT_PLAN_MISMATCH",
        )
    if not is_valid_git_oid(approved_base_head_sha):
        raise ReleaseError(
            "Approved base HEAD SHA must be a valid 40-char Git OID.",
            code="VAULT_INIT_PLAN_MISMATCH",
        )

    plan = prepare_vault_initialization_readonly(
        transport=transport,
        credential=credential,
        policy=RemoteVaultTargetPolicy(
            expected_owner=policy.expected_owner,
            expected_repo=policy.expected_repo,
            expected_branch=policy.expected_branch,
            expected_repo_node_id=policy.expected_repo_node_id,
            require_private=True,
            require_exact_cas=True,
            allow_simulated_rest_mutation=False,
            for_production=True,
        ),
        careeros_app_sha=careeros_app_sha,
        now=fixed_now.astimezone(UTC),
        run_id=fixed_run_id.strip(),
        api_host=api_host,
    )
    if plan.expected_head_sha != approved_base_head_sha or plan.plan_digest != approved_plan_digest:
        raise ReleaseError(
            "Reconstructed plan does not match owner-reviewed plan digest or HEAD.",
            code="VAULT_INIT_PLAN_MISMATCH",
        )
    return plan


def _parse_utc_iso_env(raw: str | None, *, field_name: str, code: str) -> datetime:
    if not raw or not raw.strip():
        raise ReleaseError(f"Missing required timestamp '{field_name}'.", code=code)
    try:
        parsed = datetime.fromisoformat(raw.strip())
    except ValueError as exc:
        raise ReleaseError(f"Invalid ISO-8601 timestamp '{field_name}'.", code=code) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReleaseError(
            f"Timestamp '{field_name}' must be timezone-aware.",
            code=code,
        )
    return parsed.astimezone(UTC)


def _parse_repo_env(environ: Mapping[str, str]) -> tuple[str, str, str]:
    target_repo = environ.get("TARGET_REPO", "").strip()
    if "/" not in target_repo:
        raise ReleaseError("TARGET_REPO must be 'owner/repo'.", code="INVALID_TARGET_REPO")
    owner, repo = target_repo.split("/", 1)
    expected_owner = environ.get("EXPECTED_VAULT_OWNER", "").strip()
    if not expected_owner or owner.lower() != expected_owner.lower():
        raise ReleaseError("Repository owner mismatch.", code="UNAUTHORIZED_ACTOR")
    node_id = environ.get("EXPECTED_VAULT_NODE_ID", "").strip()
    if not node_id:
        raise ReleaseError("Missing EXPECTED_VAULT_NODE_ID.", code="REPO_NODE_ID_MISMATCH")
    return expected_owner, repo, node_id


def run_live_init_prepare_from_env(
    environ: Mapping[str, str] | None = None,
    *,
    transport: HttpTransport | None = None,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> VaultInitializationPlan:
    """Entry point for read-only frozen plan preparation from workflow environment."""
    env = os.environ if environ is None else environ
    expected_owner, repo, node_id = _parse_repo_env(env)
    app_sha = env.get("CAREEROS_APP_SHA", "").strip()
    approved_head = env.get("APPROVED_BASE_HEAD_SHA", "").strip()
    fixed_now = _parse_utc_iso_env(
        env.get("FIXED_INIT_TIMESTAMP"),
        field_name="FIXED_INIT_TIMESTAMP",
        code="INVALID_VAULT_INIT_TIMESTAMP",
    )
    fixed_run_id = env.get("FIXED_INIT_RUN_ID", "").strip()
    if not fixed_run_id:
        raise ReleaseError("Missing FIXED_INIT_RUN_ID.", code="INVALID_VAULT_INIT_RUN_ID")
    if not is_valid_git_oid(app_sha):
        raise ReleaseError(
            "CAREEROS_APP_SHA must be a 40-char Git OID.", code="VAULT_INIT_PLAN_MISMATCH"
        )
    if not is_valid_git_oid(approved_head):
        raise ReleaseError(
            "APPROVED_BASE_HEAD_SHA must be a 40-char Git OID.",
            code="VAULT_INIT_PLAN_MISMATCH",
        )
    token = env.get("GH_TOKEN", "").strip()
    if not token:
        raise ReleaseError("Missing GH_TOKEN.", code="MISSING_GITHUB_TOKEN")

    plan = prepare_vault_initialization_readonly(
        transport=UrllibGitHubTransport() if transport is None else transport,
        credential=GitHubTokenCredential(token=token),
        policy=RemoteVaultTargetPolicy(
            expected_owner=expected_owner,
            expected_repo=repo,
            expected_branch=env.get("EXPECTED_VAULT_BRANCH", "main").strip() or "main",
            expected_repo_node_id=node_id,
            require_private=True,
            require_exact_cas=True,
            allow_simulated_rest_mutation=False,
            for_production=True,
        ),
        careeros_app_sha=app_sha,
        now=fixed_now,
        run_id=fixed_run_id,
        api_host=api_host,
    )
    if plan.expected_head_sha != approved_head:
        raise ReleaseError(
            "Remote HEAD does not match APPROVED_BASE_HEAD_SHA.",
            code="VAULT_INIT_PLAN_MISMATCH",
        )
    return plan


def run_live_init_execute_from_env(
    environ: Mapping[str, str] | None = None,
    *,
    transport: HttpTransport | None = None,
    now_fn: Callable[[], datetime] | None = None,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> LiveVaultInitializationResult:
    """Entry point for controlled live vault initialization from workflow environment."""
    env = os.environ if environ is None else environ
    if env.get("LIVE_VAULT_INIT_ENABLED", "false").strip() != "true":
        raise ReleaseError(
            "Live private vault initialization is disabled until reviewed activation.",
            code="PRODUCTION_LIVE_VAULT_INIT_DISABLED",
        )
    if env.get("PRODUCTION_PUBLISHING_ENABLED", "false").strip() != "false":
        raise ReleaseError(
            "Production publishing must remain disabled during live vault init.",
            code="PRODUCTION_PUBLISHING_MUST_REMAIN_DISABLED",
        )
    if env.get("PRODUCTION_SCHEDULING_ENABLED", "false").strip() != "false":
        raise ReleaseError(
            "Production scheduling must remain disabled during live vault init.",
            code="PRODUCTION_SCHEDULING_MUST_REMAIN_DISABLED",
        )

    expected_owner, repo, node_id = _parse_repo_env(env)
    raw_owner_id = env.get("EXPECTED_VAULT_OWNER_ACCOUNT_ID", "").strip()
    if not raw_owner_id.isdigit() or int(raw_owner_id) < 1:
        raise ReleaseError(
            "EXPECTED_VAULT_OWNER_ACCOUNT_ID must be a positive integer.",
            code="OWNER_ACCOUNT_ID_MISMATCH",
        )
    raw_run_id = env.get("GITHUB_RUN_ID_VAL", "").strip()
    if not raw_run_id.isdigit() or int(raw_run_id) < 1:
        raise ReleaseError("GITHUB_RUN_ID_VAL must be a positive integer.", code="INVALID_RUN_ID")

    app_sha = env.get("CAREEROS_APP_SHA", "").strip()
    workflow_sha = env.get("EXPECTED_WORKFLOW_SHA", "").strip()
    workflow_path = (
        env.get("EXPECTED_WORKFLOW_PATH", ".github/workflows/vault-live-initialize.yml").strip()
        or ".github/workflows/vault-live-initialize.yml"
    )
    approved_plan_digest = env.get("APPROVED_PLAN_DIGEST", "").strip()
    approved_head = env.get("APPROVED_BASE_HEAD_SHA", "").strip()
    fixed_now = _parse_utc_iso_env(
        env.get("FIXED_INIT_TIMESTAMP"),
        field_name="FIXED_INIT_TIMESTAMP",
        code="INVALID_VAULT_INIT_TIMESTAMP",
    )
    fixed_run_id = env.get("FIXED_INIT_RUN_ID", "").strip()
    issued_at = _parse_utc_iso_env(
        env.get("APPROVAL_ISSUED_AT"),
        field_name="APPROVAL_ISSUED_AT",
        code="INVALID_VERIFICATION_CLOCK",
    )
    expires_at = _parse_utc_iso_env(
        env.get("APPROVAL_EXPIRES_AT"),
        field_name="APPROVAL_EXPIRES_AT",
        code="INVALID_VERIFICATION_CLOCK",
    )
    token = env.get("GH_TOKEN", "").strip()
    if not token:
        raise ReleaseError("Missing GH_TOKEN.", code="MISSING_GITHUB_TOKEN")

    policy = LiveVaultInitPolicy(
        expected_owner=expected_owner,
        expected_owner_account_id=int(raw_owner_id),
        expected_repo=repo,
        expected_repo_node_id=node_id,
        expected_branch=env.get("EXPECTED_VAULT_BRANCH", "main").strip() or "main",
        expected_workflow_path=workflow_path,
        expected_workflow_sha=workflow_sha,
        expected_careeros_app_sha=app_sha,
        allow_live_execution=True,
    )
    active_transport = UrllibGitHubTransport() if transport is None else transport
    cred = GitHubTokenCredential(token=token)
    plan = reconstruct_and_verify_frozen_plan(
        transport=active_transport,
        credential=cred,
        policy=policy,
        careeros_app_sha=app_sha,
        fixed_now=fixed_now,
        fixed_run_id=fixed_run_id,
        approved_plan_digest=approved_plan_digest,
        approved_base_head_sha=approved_head,
        api_host=api_host,
    )
    approval = OwnerLiveInitApproval(
        approval_id=env.get("APPROVAL_ID", f"appr_gh_run_{raw_run_id}").strip(),
        approved_plan_digest=approved_plan_digest,
        approved_base_head_sha=approved_head,
        approved_careeros_app_sha=app_sha,
        confirmation_token=env.get("CONFIRM_LIVE_INIT", "").strip(),
        cost_recheck_verified=env.get("COST_RECHECK_ATTESTED", "").strip() == "true",
        issued_at=issued_at,
        expires_at=expires_at,
        evidence_classification="production",
    )
    return execute_live_vault_initialization(
        transport=active_transport,
        credential=cred,
        policy=policy,
        plan=plan,
        approval=approval,
        run_id=int(raw_run_id),
        now_fn=(lambda: datetime.now(UTC)) if now_fn is None else now_fn,
        api_host=api_host,
    )

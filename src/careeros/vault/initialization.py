"""Cryptographic vault initialization authorization and controlled synthetic executor (`017-C3`).

Uses a dedicated domain-separated HMAC-SHA256 contract (`careeros:vault:init_auth:v2`)
separate from `careeros.release.receipts` so vault initialization never fabricates a
`release_id` or reuses release-scoped purposes (`release_approval`, etc.).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Final, Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.collectors.models import GitHubTokenCredential
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    HttpResponse,
    HttpTransport,
    RateLimitedGitHubClient,
    UrllibGitHubTransport,
)
from careeros.errors import ReleaseError, StaleRevisionError, StorageError
from careeros.git_oid import is_valid_git_oid
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.vault.bootstrap import (
    DEFAULT_VAULT_INIT_CLOCK_SKEW_SECONDS,
    EXPECTED_VAULT_INIT_CONFIRMATION,
    MAX_VAULT_INIT_CLOCK_SKEW_SECONDS,
    MAX_VAULT_INIT_LIFETIME_SECONDS,
    ReadOnlyGitHubTransport,
    RemoteVaultTargetPolicy,
    VaultInitializationAuthorization,
    VaultInitializationPlan,
    _canonical_bundle_digest,
    _canonical_file_digests,
    bootstrap_remote_vault_guarded,
    verify_remote_vault_repository,
    verify_vault_initialization_authorization,
)
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.models import ALLOWED_VAULT_WRITE_PATHS, VAULT_SCHEMA_VERSION
from careeros.vault.store import _manifest_digest

_VAULT_INIT_AUTH_DOMAIN: Final[bytes] = b"careeros:vault:init_auth:v2\n"
_HEX64_PATTERN: Final[str] = r"^[0-9a-f]{64}$"
MIN_VAULT_INIT_KEY_BYTES: Final[int] = 32
_FORBIDDEN_TRANSPORT_MODULES: Final[frozenset[str]] = frozenset(
    {"urllib", "http", "socket", "ssl", "requests", "httpx"}
)


class SyntheticVaultTransport:
    """Marker base class for in-memory synthetic transports (defense-in-depth only).

    Note: Arbitrary Python code execution is not equivalent to an infrastructure sandbox;
    live credentials must never be present inside synthetic execution environments.
    """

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
        """Execute an in-memory synthetic HTTP request."""
        raise NotImplementedError


def _assert_synthetic_transport_isolated(transport: object) -> None:
    """Reject genuine network transports, forwarding proxies, and non-synthetic wrappers."""
    if not isinstance(transport, SyntheticVaultTransport):
        raise ReleaseError(
            "Controlled synthetic vault initialization requires an isolated "
            "SyntheticVaultTransport.",
            code="UNTRUSTED_SYNTHETIC_TRANSPORT",
        )
    visited: set[int] = set()
    stack: list[object] = [transport]
    depth = 0
    while stack and depth < 64:
        depth += 1
        obj = stack.pop()
        obj_id = id(obj)
        if obj_id in visited:
            continue
        visited.add(obj_id)

        if isinstance(obj, UrllibGitHubTransport):
            raise ReleaseError(
                "Network-capable UrllibGitHubTransport is forbidden in synthetic initialization.",
                code="UNTRUSTED_SYNTHETIC_TRANSPORT",
            )
        mod_root = type(obj).__module__.split(".", 1)[0]
        if mod_root in _FORBIDDEN_TRANSPORT_MODULES or obj in (
            sys.modules.get("urllib"),
            sys.modules.get("http"),
            sys.modules.get("socket"),
        ):
            raise ReleaseError(
                "Network-capable module/object is forbidden inside synthetic transport.",
                code="UNTRUSTED_SYNTHETIC_TRANSPORT",
            )
        if obj is not transport and callable(getattr(obj, "request", None)):
            if not isinstance(obj, SyntheticVaultTransport):
                raise ReleaseError(
                    "Delegating/forwarding non-synthetic transport wrapper is forbidden.",
                    code="UNTRUSTED_SYNTHETIC_TRANSPORT",
                )

        if isinstance(obj, Mapping):
            stack.extend(obj.values())
        elif isinstance(obj, (list, tuple, set, frozenset)):
            stack.extend(obj)
        else:
            obj_dict = getattr(obj, "__dict__", None)
            if isinstance(obj_dict, dict):
                stack.extend(obj_dict.values())
            for slot in getattr(type(obj), "__slots__", ()):
                if isinstance(slot, str) and hasattr(obj, slot):
                    stack.append(getattr(obj, slot))


class VaultInitSigningKeyPolicy(StrictBaseModel):
    """Per-key authorization, rotation window, and revocation policy for vault init."""

    key_id: NonEmptyStr = Field(max_length=128)
    authorized_issuers: frozenset[StrictStr] = Field(default_factory=frozenset)
    authorized_purposes: frozenset[Literal["runtime_vault_initialization"]] = Field(
        default_factory=frozenset
    )
    revoked: StrictBool = False
    not_before: UtcDatetime | None = None
    not_after: UtcDatetime | None = None


def _init_signing_bytes(
    *,
    authorization: VaultInitializationAuthorization,
    plan_digest: str,
) -> bytes:
    payload: dict[str, object] = {
        "authorization_id": authorization.authorization_id,
        "operation_purpose": authorization.operation_purpose,
        "issuer_id": authorization.issuer_id,
        "key_id": authorization.key_id,
        "owner_scope": authorization.owner_scope,
        "expected_owner": authorization.expected_owner,
        "expected_repo": authorization.expected_repo,
        "expected_repo_node_id": authorization.expected_repo_node_id,
        "expected_branch": authorization.expected_branch,
        "expected_head_sha": authorization.expected_head_sha,
        "careeros_app_sha": authorization.careeros_app_sha,
        "canonical_bundle_digest": authorization.canonical_bundle_digest,
        "plan_digest": plan_digest,
        "confirmation_token": authorization.confirmation_token,
        "evidence_classification": authorization.evidence_classification,
        "issued_at": authorization.issued_at.astimezone(UTC).isoformat(),
        "expires_at": authorization.expires_at.astimezone(UTC).isoformat(),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _VAULT_INIT_AUTH_DOMAIN + encoded


class VaultInitHmacAuthority:
    """Trusted HMAC-SHA256 issuer/verifier for runtime vault initialization authorization."""

    def __init__(
        self,
        key_ring: dict[str, bytes],
        *,
        key_policies: dict[str, VaultInitSigningKeyPolicy],
        max_lifetime_seconds: int = MAX_VAULT_INIT_LIFETIME_SECONDS,
        max_clock_skew_seconds: int = DEFAULT_VAULT_INIT_CLOCK_SKEW_SECONDS,
        allow_production_evidence: bool = False,
    ) -> None:
        if max_lifetime_seconds < 1 or max_lifetime_seconds > MAX_VAULT_INIT_LIFETIME_SECONDS:
            raise ValueError("max_lifetime_seconds out of permitted bounds.")
        if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_VAULT_INIT_CLOCK_SKEW_SECONDS:
            raise ValueError("max_clock_skew_seconds out of permitted bounds.")
        self._key_ring: dict[str, bytes] = dict(key_ring)
        self._key_policies: dict[str, VaultInitSigningKeyPolicy] = dict(key_policies)
        self._max_lifetime_seconds = max_lifetime_seconds
        self._max_clock_skew_seconds = max_clock_skew_seconds
        self._allow_production_evidence = allow_production_evidence

    def __repr__(self) -> str:
        return "VaultInitHmacAuthority(<redacted>)"

    def _validate_key_policy(
        self,
        *,
        key_id: str,
        issuer_id: str,
        purpose: str,
        evaluation_time: datetime,
    ) -> bytes:
        key = self._key_ring.get(key_id)
        if not isinstance(key, bytes) or len(key) < MIN_VAULT_INIT_KEY_BYTES:
            raise ReleaseError(
                "Vault initialization signing key is unknown or below minimum length.",
                code="VAULT_INIT_KEY_INVALID",
            )
        raw_policy = self._key_policies.get(key_id)
        if raw_policy is None:
            raise ReleaseError(
                "Vault initialization signing key has no authorization policy.",
                code="VAULT_INIT_KEY_UNAUTHORIZED",
            )
        try:
            policy = VaultInitSigningKeyPolicy.model_validate(
                raw_policy.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise ReleaseError(
                "Vault initialization signing key policy is invalid.",
                code="VAULT_INIT_KEY_POLICY_INVALID",
            ) from exc

        if policy.key_id != key_id:
            raise ReleaseError(
                "Vault initialization key policy mismatch.",
                code="VAULT_INIT_KEY_POLICY_MISMATCH",
            )
        if policy.revoked:
            raise ReleaseError(
                "Vault initialization signing key has been revoked.",
                code="VAULT_INIT_KEY_REVOKED",
            )
        if issuer_id not in policy.authorized_issuers:
            raise ReleaseError(
                "Vault initialization issuer is not authorized for signing key.",
                code="VAULT_INIT_ISSUER_UNAUTHORIZED",
            )
        if purpose != "runtime_vault_initialization" or purpose not in policy.authorized_purposes:
            raise ReleaseError(
                "Vault initialization key is not authorized for requested purpose.",
                code="VAULT_INIT_PURPOSE_UNAUTHORIZED",
            )
        now_utc = evaluation_time.astimezone(UTC)
        if (
            policy.not_before is not None
            and policy.not_after is not None
            and policy.not_after <= policy.not_before
        ):
            raise ReleaseError(
                "Vault initialization key validity window is invalid.",
                code="VAULT_INIT_KEY_WINDOW_INVALID",
            )
        if policy.not_before is not None and now_utc < policy.not_before.astimezone(UTC):
            raise ReleaseError(
                "Vault initialization signing key is not yet valid.",
                code="VAULT_INIT_KEY_NOT_YET_VALID",
            )
        if policy.not_after is not None and now_utc >= policy.not_after.astimezone(UTC):
            raise ReleaseError(
                "Vault initialization signing key has expired.",
                code="VAULT_INIT_KEY_EXPIRED",
            )
        return key

    def issue_authorization(
        self,
        *,
        plan: VaultInitializationPlan,
        authorization_id: str,
        issuer_id: str,
        key_id: str,
        issued_at: datetime,
        expires_at: datetime,
        evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic",
        confirmation_token: str = "CONFIRM_PRIVATE_VAULT_INITIALIZATION",
    ) -> VaultInitializationAuthorization:
        """Issue a domain-separated, HMAC-SHA256 signed initialization authorization."""
        if issued_at.tzinfo is None or expires_at.tzinfo is None:
            raise ReleaseError(
                "Authorization issuance requires timezone-aware timestamps.",
                code="INVALID_VAULT_INIT_TIMESTAMPS",
            )
        issued_utc = issued_at.astimezone(UTC)
        expires_utc = expires_at.astimezone(UTC)
        if expires_utc <= issued_utc:
            raise ReleaseError(
                "Authorization expires_at must be after issued_at.",
                code="EXPIRED_VAULT_INIT_AUTHORIZATION",
            )
        if expires_utc - issued_utc > timedelta(seconds=self._max_lifetime_seconds):
            raise ReleaseError(
                "Authorization lifetime exceeds maximum permitted bound.",
                code="EXCESSIVE_VAULT_INIT_LIFETIME",
            )
        if confirmation_token != EXPECTED_VAULT_INIT_CONFIRMATION:
            raise ReleaseError(
                "Authorization requires exact expected confirmation token.",
                code="INVALID_VAULT_INIT_CONFIRMATION",
            )
        key = self._validate_key_policy(
            key_id=key_id,
            issuer_id=issuer_id,
            purpose="runtime_vault_initialization",
            evaluation_time=issued_utc,
        )
        unsigned = VaultInitializationAuthorization(
            authorization_id=authorization_id,
            operation_purpose="runtime_vault_initialization",
            issuer_id=issuer_id,
            key_id=key_id,
            owner_scope=plan.expected_owner,
            expected_owner=plan.expected_owner,
            expected_repo=plan.expected_repo,
            expected_repo_node_id=plan.expected_repo_node_id,
            expected_branch=plan.expected_branch,
            expected_head_sha=plan.expected_head_sha,
            careeros_app_sha=plan.careeros_app_sha,
            canonical_bundle_digest=plan.canonical_bundle_digest,
            plan_digest=plan.plan_digest,
            evidence_classification=evidence_classification,
            issued_at=issued_utc,
            expires_at=expires_utc,
            confirmation_token=confirmation_token,
        )
        msg = _init_signing_bytes(authorization=unsigned, plan_digest=plan.plan_digest)
        sig = hmac.new(key, msg, hashlib.sha256).hexdigest()
        return unsigned.model_copy(update={"signature": sig})

    def verify_initialization_authorization(
        self,
        authorization: VaultInitializationAuthorization,
        *,
        plan: VaultInitializationPlan,
        now: datetime,
    ) -> bool:
        """Verify key policy, domain-separated HMAC signature, and evidence classification."""
        if (
            not self._allow_production_evidence
            and authorization.evidence_classification == "production"
        ):
            return False
        if not authorization.issuer_id.strip() or not authorization.key_id.strip():
            return False
        if authorization.plan_digest is None or authorization.plan_digest != plan.plan_digest:
            return False
        if authorization.confirmation_token != EXPECTED_VAULT_INIT_CONFIRMATION:
            return False
        if len(authorization.signature) != 64:
            return False
        try:
            key = self._validate_key_policy(
                key_id=authorization.key_id,
                issuer_id=authorization.issuer_id,
                purpose=authorization.operation_purpose,
                evaluation_time=now,
            )
        except ReleaseError:
            return False
        msg = _init_signing_bytes(authorization=authorization, plan_digest=plan.plan_digest)
        expected_sig = hmac.new(key, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_sig, authorization.signature)


class VaultInitializationExecutionResult(StrictBaseModel):
    """Sanitized result of controlled synthetic vault initialization and post-write readback."""

    status: Literal["initialized"] = "initialized"
    schema_version: Literal["1.0.0"] = "1.0.0"
    revision: Literal[0] = 0
    revision_id: Annotated[NonEmptyStr, Field(max_length=64)]
    manifest_digest: Sha256Digest
    canonical_bundle_digest: Sha256Digest
    plan_digest: Sha256Digest
    unrelated_files_count: StrictInt = Field(ge=0)
    mutated: StrictBool
    readback_verified: Literal[True] = True
    production_publishing_enabled: Literal[False] = False
    production_scheduling_enabled: Literal[False] = False


class VaultInitializationExecutionContext(StrictBaseModel):
    """Trusted execution context separating caller inputs, observations, auth, and cost."""

    # Caller-provided inputs
    trigger_type: NonEmptyStr = Field(max_length=64)
    workflow_operation: NonEmptyStr = Field(max_length=64)
    activation_requested: StrictBool = False
    live_execution_requested: StrictBool = False

    # Independently verified platform/repository observations
    observed_owner: NonEmptyStr = Field(max_length=128)
    observed_repo: NonEmptyStr = Field(max_length=128)
    observed_repo_node_id: NonEmptyStr = Field(max_length=128)
    observed_visibility: StrictStr
    observed_branch: NonEmptyStr = Field(max_length=128)
    observed_head_sha: NonEmptyStr = Field(max_length=64)
    verified_app_sha: NonEmptyStr = Field(max_length=64)

    # Trusted authorization evidence
    owner_identity_verified: StrictBool = False
    authorized_owner_login: StrictStr = ""
    canonical_plan_digest: Sha256Digest
    authorization_expires_at: UtcDatetime

    # Operational cost-readiness
    cost_readiness_verified: StrictBool = False
    billing_recheck_completed: StrictBool = False


def evaluate_vault_initialization_context(
    *,
    context: VaultInitializationExecutionContext,
    policy: RemoteVaultTargetPolicy,
    plan: VaultInitializationPlan,
    verified_now: datetime,
) -> None:
    """Validate execution context and unconditionally reject live/production execution."""
    if verified_now.tzinfo is None or verified_now.utcoffset() is None:
        raise ReleaseError(
            "Execution context evaluation requires timezone-aware UTC timestamp.",
            code="INVALID_VERIFICATION_CLOCK",
        )
    if context.workflow_operation != "runtime_vault_initialization":
        raise ReleaseError(
            "Unexpected workflow operation in vault initialization execution context.",
            code="INVALID_EXECUTION_CONTEXT",
        )
    if context.trigger_type != "workflow_dispatch":
        raise ReleaseError(
            "Vault initialization requires manual workflow_dispatch trigger.",
            code="UNEXPECTED_TRIGGER_TYPE",
        )
    if (
        not context.owner_identity_verified
        or context.authorized_owner_login.strip().lower() != policy.expected_owner.lower()
    ):
        raise ReleaseError(
            "Owner identity is not independently verified for vault initialization.",
            code="UNVERIFIED_OWNER_IDENTITY",
        )
    if (
        context.observed_visibility != "private"
        or context.observed_owner.lower() != policy.expected_owner.lower()
        or context.observed_repo != policy.expected_repo
        or context.observed_repo_node_id != policy.expected_repo_node_id
        or context.observed_branch != policy.expected_branch
        or context.observed_head_sha != plan.expected_head_sha
        or context.verified_app_sha != plan.careeros_app_sha
    ):
        raise ReleaseError(
            "Observed repository or application identity contradicts execution policy/plan.",
            code="EXECUTION_CONTEXT_MISMATCH",
        )
    if context.canonical_plan_digest != plan.plan_digest:
        raise ReleaseError(
            "Execution context canonical_plan_digest contradicts prepared plan.",
            code="EXECUTION_CONTEXT_PLAN_MISMATCH",
        )
    if context.authorization_expires_at.astimezone(UTC) <= verified_now.astimezone(UTC):
        raise ReleaseError(
            "Execution context authorization has expired.",
            code="EXPIRED_VAULT_INIT_AUTHORIZATION",
        )
    if not context.cost_readiness_verified or not context.billing_recheck_completed:
        raise ReleaseError(
            "Current zero-cost billing recheck is required before vault initialization.",
            code="COST_READINESS_UNVERIFIED",
        )
    if policy.for_production or context.live_execution_requested:
        raise ReleaseError(
            "Production remote vault initialization is disabled until Phase 8 qualification.",
            code="PRODUCTION_VAULT_BOOTSTRAP_DISABLED",
        )


def execute_authorized_vault_initialization(
    *,
    transport: HttpTransport,
    credential: GitHubTokenCredential,
    policy: RemoteVaultTargetPolicy,
    plan: VaultInitializationPlan,
    authorization: VaultInitializationAuthorization | None,
    verifier: VaultInitHmacAuthority | None,
    expected_careeros_app_sha: str,
    now_fn: Callable[[], datetime],
    context: VaultInitializationExecutionContext | None = None,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> VaultInitializationExecutionResult:
    """Execute controlled synthetic exact-CAS initialization after trusted authorization."""
    if policy.for_production:
        raise ReleaseError(
            "Production remote vault initialization is disabled until Phase 8 qualification.",
            code="PRODUCTION_VAULT_BOOTSTRAP_DISABLED",
        )
    _assert_synthetic_transport_isolated(transport)

    verified_now = now_fn()
    if context is not None:
        evaluate_vault_initialization_context(
            context=context,
            policy=policy,
            plan=plan,
            verified_now=verified_now,
        )
    verify_vault_initialization_authorization(
        plan=plan,
        authorization=authorization,
        verifier=verifier,
        policy=policy,
        verified_now=verified_now,
        expected_careeros_app_sha=expected_careeros_app_sha,
    )

    ro_client = RateLimitedGitHubClient(
        transport=ReadOnlyGitHubTransport(transport),
        credential=credential,
        allowed_host=api_host,
    )
    preflight = verify_remote_vault_repository(ro_client, policy=policy, api_host=api_host)
    storage_ro = GitHubVaultStorage(
        client=ro_client,
        owner=policy.expected_owner,
        repo=policy.expected_repo,
        branch=policy.expected_branch,
        api_host=api_host,
        exact_cas=True,
        expected_repo_node_id=policy.expected_repo_node_id,
        for_production=False,
    )

    if preflight.vault_state == "initialized":
        storage_ro.load_bundle()
        raise StorageError(
            "Cannot initialize vault: remote repository is already initialized and "
            "authoritative durable replay provenance is unavailable."
        )

    if preflight.head_commit_sha != plan.expected_head_sha:
        raise StaleRevisionError(
            f"Initialization HEAD changed since preparation: expected '{plan.expected_head_sha}', "
            f"found '{preflight.head_commit_sha}'."
        )

    pre_write_now = now_fn()
    verify_vault_initialization_authorization(
        plan=plan,
        authorization=authorization,
        verifier=verifier,
        policy=policy,
        verified_now=pre_write_now,
        expected_careeros_app_sha=expected_careeros_app_sha,
    )

    rw_client = RateLimitedGitHubClient(
        transport=transport,
        credential=credential,
        allowed_host=api_host,
    )
    report = bootstrap_remote_vault_guarded(
        client=rw_client,
        policy=policy,
        now=plan.initialization_now,
        run_id=plan.initialization_run_id,
        expected_base_commit_sha=plan.expected_head_sha,
        allow_existing=False,
        api_host=api_host,
    )

    if not is_valid_git_oid(report.revision_id) or report.revision_id == plan.expected_head_sha:
        raise StorageError("Post-write initialization returned invalid or non-advancing SHA.")

    post_preflight = verify_remote_vault_repository(ro_client, policy=policy, api_host=api_host)
    post_bundle, post_handle = storage_ro.load_bundle()
    k = post_bundle.knowledge
    if (
        post_preflight.head_commit_sha != report.revision_id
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
        raise StorageError("Independent post-write vault verification failed.")

    return VaultInitializationExecutionResult(
        status="initialized",
        revision_id=post_handle.revision_id,
        manifest_digest=post_handle.manifest_digest,
        canonical_bundle_digest=plan.canonical_bundle_digest,
        plan_digest=plan.plan_digest,
        unrelated_files_count=post_preflight.unrelated_files_count,
        mutated=True,
    )

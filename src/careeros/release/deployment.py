"""Provider-independent atomic deployment adapter & synthetic transport (`T-702` Part 2B)."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Literal, Protocol

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.errors import ReleaseError, StaleRevisionError, StorageError
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel
from careeros.release.approval import (
    AuthorizationPayloadContext,
    compute_approval_digest,
    compute_authorization_payload_digest,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseState,
    canonical_release_json,
    compute_candidate_binding_digest,
    sha256_bytes,
    validate_asset_path_map,
    validate_safe_public_asset_path,
    verify_artifact_inventory,
)
from careeros.release.persistence import (
    AuthenticatedReleasePersistence,
    PersistenceAuthorizationContext,
)
from careeros.release.receipts import AuthenticatedReceiptEnvelope, HmacReceiptAuthority
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    transition_release_state,
)
from careeros.release.store import build_release_store_snapshot

_FORBIDDEN_DEPLOY_PATH_TOKENS = (".env", "secret", "credential", "career-vault", ".github/")


class DeploymentTargetConfig(StrictBaseModel):
    """Trusted target repository, branch, and explicit content-only allowlist."""

    repository: NonEmptyStr = Field(max_length=200)
    branch: NonEmptyStr = Field(default="main", max_length=128)
    deployment_target: NonEmptyStr = Field(max_length=128)
    allowed_content_paths: frozenset[StrictStr]
    max_retries: StrictInt = Field(default=2, ge=0, le=5)


class DeploymentPlan(StrictBaseModel):
    """Deterministic, pure content-only release plan separate from external writes."""

    release_id: NonEmptyStr = Field(max_length=128)
    repository: NonEmptyStr = Field(max_length=200)
    branch: NonEmptyStr = Field(max_length=128)
    deployment_target: NonEmptyStr = Field(max_length=128)
    deployment_identifier: NonEmptyStr = Field(max_length=128)
    expected_base_revision: NonEmptyStr = Field(max_length=128)
    binding_digest: Sha256Digest
    artifact_digests: dict[StrictStr, Sha256Digest]
    preserved_paths_count: StrictInt = Field(ge=0)
    commit_message: NonEmptyStr = Field(max_length=300)
    plan_digest: Sha256Digest


class DeploymentExecutionResult(StrictBaseModel):
    """Outcome of executing an atomic content-only deployment (always stops at `VERIFYING`)."""

    release_id: NonEmptyStr = Field(max_length=128)
    deployment_identifier: NonEmptyStr = Field(max_length=128)
    repository: NonEmptyStr = Field(max_length=200)
    branch: NonEmptyStr = Field(max_length=128)
    deployment_target: NonEmptyStr = Field(max_length=128)
    base_commit_sha: NonEmptyStr = Field(max_length=128)
    target_commit_sha: NonEmptyStr = Field(max_length=128)
    plan_digest: Sha256Digest
    status: Literal["applied", "replayed", "reconciled"]
    persisted_state: ReleaseState
    attempts_used: StrictInt = Field(ge=0)
    transport_kind: Literal["synthetic", "production"]
    hosting_atomicity_verified: StrictBool = False


class TransientTransportError(ReleaseError):
    """Retryable transport error raised before a commit reference update completes."""


class AmbiguousTransportError(ReleaseError):
    """Transport timeout/error where the external commit may or may not have landed."""


class DeploymentTransportProtocol(Protocol):
    """Provider-independent atomic Git release transport contract."""

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]: ...

    def read_head_commit(self, repository: str, branch: str) -> str: ...

    def read_tree_paths(self, repository: str, commit_sha: str) -> frozenset[str]: ...

    def apply_atomic_release_commit(
        self,
        *,
        repository: str,
        branch: str,
        expected_base_sha: str,
        files: dict[str, bytes],
        commit_message: str,
        force: bool = False,
    ) -> str: ...


def compute_deterministic_commit_sha(
    *,
    parent_sha: str,
    files: dict[str, bytes],
    commit_message: str,
) -> str:
    """Compute a deterministic synthetic Git-like commit SHA for idempotent replay."""
    payload = {
        "parent_sha": parent_sha,
        "files": {k: sha256_bytes(v) for k, v in sorted(files.items())},
        "commit_message": commit_message,
    }
    return hashlib.sha256(canonical_release_json(payload)).hexdigest()[:40]


class SyntheticGitDeploymentTransport:
    """Deterministic in-memory Git Data API double preserving unrelated files."""

    def __init__(
        self,
        *,
        repository: str,
        branch: str = "main",
        initial_commit_sha: str,
        initial_files: dict[str, bytes],
        fail_transient_count: int = 0,
        ambiguous_after_write: bool = False,
    ) -> None:
        self._repository = repository
        self._branch = branch
        self._head_sha = initial_commit_sha
        self._trees: dict[str, dict[str, bytes]] = {initial_commit_sha: dict(initial_files)}
        self._fail_transient_remaining = fail_transient_count
        self._ambiguous_after_write = ambiguous_after_write
        self.write_calls: int = 0

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]:
        return "synthetic"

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

    def read_head_commit(self, repository: str, branch: str) -> str:
        self._check_target(repository, branch)
        return self._head_sha

    def read_tree_paths(self, repository: str, commit_sha: str) -> frozenset[str]:
        self._check_target(repository)
        tree = self._trees.get(commit_sha)
        if tree is None:
            raise ReleaseError("Unknown commit SHA in synthetic transport.", code="COMMIT_UNKNOWN")
        return frozenset(tree)

    def read_file(self, commit_sha: str, path: str) -> bytes | None:
        tree = self._trees.get(commit_sha)
        return tree.get(path) if tree is not None else None

    def apply_atomic_release_commit(
        self,
        *,
        repository: str,
        branch: str,
        expected_base_sha: str,
        files: dict[str, bytes],
        commit_message: str,
        force: bool = False,
    ) -> str:
        self._check_target(repository, branch)
        if force:
            raise ReleaseError(
                "Force-push reference updates are unconditionally forbidden.",
                code="FORCE_PUSH_FORBIDDEN",
            )
        self.write_calls += 1
        if self._fail_transient_remaining > 0:
            self._fail_transient_remaining -= 1
            raise TransientTransportError(
                "Simulated transient transport failure.",
                code="TRANSPORT_TRANSIENT_ERROR",
            )
        if self._head_sha != expected_base_sha:
            raise StaleRevisionError(
                f"Concurrent target change: expected '{expected_base_sha}', "
                f"actual '{self._head_sha}'."
            )
        new_sha = compute_deterministic_commit_sha(
            parent_sha=expected_base_sha,
            files=files,
            commit_message=commit_message,
        )
        new_tree = dict(self._trees[expected_base_sha])
        for path, content in files.items():
            new_tree[path] = content
        self._trees[new_sha] = new_tree
        self._head_sha = new_sha
        if self._ambiguous_after_write:
            self._ambiguous_after_write = False
            raise AmbiguousTransportError(
                "Simulated timeout after external commit landed.",
                code="TRANSPORT_AMBIGUOUS_TIMEOUT",
            )
        return new_sha


class DisabledProductionDeploymentTransport:
    """Explicit production transport placeholder that refuses all writes while disabled."""

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]:
        return "production"

    def read_head_commit(self, repository: str, branch: str) -> str:
        raise ReleaseError(
            "Production deployment transport is disabled in T-702 Part 2B.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    def read_tree_paths(self, repository: str, commit_sha: str) -> frozenset[str]:
        raise ReleaseError(
            "Production deployment transport is disabled in T-702 Part 2B.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    def apply_atomic_release_commit(
        self,
        *,
        repository: str,
        branch: str,
        expected_base_sha: str,
        files: dict[str, bytes],
        commit_message: str,
        force: bool = False,
    ) -> str:
        raise ReleaseError(
            "Production deployment transport is disabled in T-702 Part 2B.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )


def _compute_plan_digest(payload: dict[str, object]) -> Sha256Digest:
    return sha256_bytes(canonical_release_json(payload))


def build_deployment_plan(
    *,
    binding: CandidateApprovalBinding,
    target_config: DeploymentTargetConfig,
    deployment_identifier: str,
    current_head_sha: str,
    existing_tree_paths: frozenset[str],
    artifact_bytes: dict[str, bytes] | None,
) -> DeploymentPlan:
    """Validate approved inventory, safety, and target revision; return deterministic plan."""
    if not deployment_identifier or not deployment_identifier.strip():
        raise ReleaseError(
            "deployment_identifier must be non-empty.",
            code="DEPLOYMENT_ID_REQUIRED",
        )
    if current_head_sha != binding.expected_portfolio_revision:
        raise StaleRevisionError(
            f"Target revision changed: expected '{binding.expected_portfolio_revision}', "
            f"actual '{current_head_sha}'."
        )

    ok_inv, inv_errs = verify_artifact_inventory(
        binding.public_asset_digests,
        artifact_bytes,
        require_bytes=True,
    )
    if not ok_inv or artifact_bytes is None:
        raise ReleaseError(
            f"Approved artifact inventory verification failed: {', '.join(inv_errs)}.",
            code="DEPLOYMENT_ARTIFACT_INVALID",
        )

    ok_map, map_err = validate_asset_path_map(dict(binding.public_asset_digests))
    if not ok_map:
        raise ReleaseError(
            f"Unsafe artifact path map: {map_err}.",
            code="DEPLOYMENT_PATH_UNSAFE",
        )

    for path in sorted(artifact_bytes):
        ok_p, reason = validate_safe_public_asset_path(path)
        if not ok_p:
            raise ReleaseError(
                f"Unsafe deployment path rejected: {reason}.",
                code="DEPLOYMENT_PATH_UNSAFE",
            )
        low = path.lower()
        if any(tok in low for tok in _FORBIDDEN_DEPLOY_PATH_TOKENS):
            raise ReleaseError(
                f"Forbidden sensitive/internal path rejected: '{path}'.",
                code="DEPLOYMENT_PATH_FORBIDDEN",
            )
        if path not in target_config.allowed_content_paths:
            raise ReleaseError(
                f"Path '{path}' is outside allowed content-only deployment scope.",
                code="DEPLOYMENT_PATH_NOT_ALLOWED",
            )

    preserved_count = len(existing_tree_paths - set(artifact_bytes))
    binding_digest = compute_candidate_binding_digest(binding)
    sorted_digests = dict(sorted(binding.public_asset_digests.items()))
    commit_msg = f"release({binding.release_id}): content-only update [{deployment_identifier}]"
    plan_payload: dict[str, object] = {
        "release_id": binding.release_id,
        "repository": target_config.repository,
        "branch": target_config.branch,
        "deployment_target": target_config.deployment_target,
        "deployment_identifier": deployment_identifier,
        "expected_base_revision": current_head_sha,
        "binding_digest": binding_digest,
        "artifact_digests": sorted_digests,
        "preserved_paths_count": preserved_count,
        "commit_message": commit_msg,
    }
    return DeploymentPlan(
        release_id=binding.release_id,
        repository=target_config.repository,
        branch=target_config.branch,
        deployment_target=target_config.deployment_target,
        deployment_identifier=deployment_identifier,
        expected_base_revision=current_head_sha,
        binding_digest=binding_digest,
        artifact_digests=sorted_digests,
        preserved_paths_count=preserved_count,
        commit_message=commit_msg,
        plan_digest=_compute_plan_digest(plan_payload),
    )


def execute_atomic_deployment(
    *,
    persistence: AuthenticatedReleasePersistence,
    transport: DeploymentTransportProtocol,
    target_config: DeploymentTargetConfig,
    release_id: str,
    approval_id: str,
    approval_receipt_id: str,
    qa_receipt_execution_id: str,
    policy_version: str,
    deployment_identifier: str,
    artifact_bytes: dict[str, bytes] | None,
    deploy_event_id: str,
    verify_event_id: str,
    actor: str,
    deploy_authorization_envelope: AuthenticatedReceiptEnvelope,
    receipt_authority: HmacReceiptAuthority,
    expected_issuer_id: str,
    evaluation_time: datetime,
    for_production: bool = True,
) -> DeploymentExecutionResult:
    """Persist `DEPLOYING`, execute single atomic Git commit, persist `VERIFYING` (not PUBLISHED).

    NOTE: An atomic Git commit does NOT guarantee atomic multi-file deployment by an external
    hosting provider. Independent live HTTP/artifact verification is required before `PUBLISHED`.
    """
    if for_production or transport.transport_kind == "production":
        raise ReleaseError(
            "Production publishing and production transport writes are disabled.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    snap = persistence.load_snapshot()
    lifecycle = snap.lifecycles.get(release_id)
    if lifecycle is None:
        raise ReleaseError(
            "Release lifecycle not found in authoritative storage.",
            code="RELEASE_LIFECYCLE_NOT_FOUND",
        )
    if lifecycle.state != ReleaseState.APPROVED:
        raise ReleaseError(
            f"Deployment requires APPROVED lifecycle, got '{lifecycle.state.value}'.",
            code="RELEASE_NOT_APPROVED",
        )
    orig_approval = snap.approvals.get(approval_id)
    if orig_approval is None or orig_approval.release_id != release_id:
        raise ReleaseError(
            "Original approval record missing or mismatched.",
            code="APPROVAL_RECORD_REQUIRED",
        )
    appr_receipt = snap.receipts.get(approval_receipt_id)
    if (
        appr_receipt is None
        or appr_receipt.purpose != "release_approval"
        or appr_receipt.release_id != release_id
    ):
        raise ReleaseError(
            "Previously persisted release_approval receipt is missing or invalid.",
            code="APPROVAL_RECEIPT_INVALID",
        )

    bnd = lifecycle.candidate_binding
    b_dig = compute_candidate_binding_digest(bnd)
    current_head = transport.read_head_commit(target_config.repository, target_config.branch)
    existing_paths = transport.read_tree_paths(target_config.repository, current_head)

    plan = build_deployment_plan(
        binding=bnd,
        target_config=target_config,
        deployment_identifier=deployment_identifier,
        current_head_sha=current_head,
        existing_tree_paths=existing_paths,
        artifact_bytes=artifact_bytes,
    )
    assert artifact_bytes is not None
    planned_commit_sha = compute_deterministic_commit_sha(
        parent_sha=current_head,
        files=artifact_bytes,
        commit_message=plan.commit_message,
    )

    deploy_event = ReleaseTransitionEvent(
        event_id=deploy_event_id,
        release_id=release_id,
        expected_revision=lifecycle.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=evaluation_time,
        actor=actor,
        reason=f"Authorized atomic deployment {deployment_identifier}",
        deployment_target=target_config.deployment_target,
        deployment_identifier=deployment_identifier,
        target_commit_sha=planned_commit_sha,
    )
    expected_dep_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="deployment_authorization",
            release_id=release_id,
            binding_digest=b_dig,
            approval_id=orig_approval.approval_id,
            approval_digest=compute_approval_digest(orig_approval),
            approval_receipt_id=appr_receipt.receipt_id,
            qa_report_digest=bnd.qa_report_digest,
            qa_receipt_execution_id=qa_receipt_execution_id,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            expected_lifecycle_revision=lifecycle.revision,
            expected_portfolio_revision=bnd.expected_portfolio_revision,
            deployment_target=target_config.deployment_target,
            deployment_identifier=deployment_identifier,
            event_digest=compute_event_payload_digest(deploy_event),
            policy_version=policy_version,
        )
    )
    deploying = transition_release_state(
        lifecycle,
        deploy_event,
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=release_id,
            binding_digest=b_dig,
            expected_payload_digest=expected_dep_dig,
            authority_mode="simulation",
            receipt_envelope=deploy_authorization_envelope,
        ),
        receipt_authority=receipt_authority,
        expected_issuer_id=expected_issuer_id,
        expected_payload_digest=expected_dep_dig,
        trusted_evaluation_time=evaluation_time,
    )
    dep_ctx = PersistenceAuthorizationContext(
        approval_id=orig_approval.approval_id,
        approval_receipt_id=appr_receipt.receipt_id,
        qa_report_digest=bnd.qa_report_digest,
        qa_receipt_execution_id=qa_receipt_execution_id,
        policy_version=policy_version,
        deployment_target=target_config.deployment_target,
        deployment_identifier=deployment_identifier,
    )
    # Persist DEPLOYING durably BEFORE any external repository mutation.
    snap_deploying = persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap.revision + 1,
            updated_at=evaluation_time,
            pending_release_id=snap.pending_release_id,
            last_verified_release_id=snap.last_verified_release_id,
            recovery_required=snap.recovery_required,
            recovery_reason=snap.recovery_reason,
            manifests=dict(snap.manifests),
            lifecycles={**snap.lifecycles, release_id: deploying},
            approvals=dict(snap.approvals),
            receipts={
                **snap.receipts,
                deploy_authorization_envelope.receipt_id: deploy_authorization_envelope,
            },
        ),
        expected_store_revision=snap.revision,
        evaluation_time=evaluation_time,
        for_production=False,
        authorization_context=dep_ctx,
        expected_deployment_payload_digest=expected_dep_dig,
    )

    # Execute atomic commit with bounded transient retry & ambiguous-outcome reconciliation.
    attempts = 0
    status: Literal["applied", "replayed", "reconciled"] = "applied"
    landed_sha: str | None = None
    max_attempts = target_config.max_retries + 1
    while attempts < max_attempts:
        attempts += 1
        try:
            landed_sha = transport.apply_atomic_release_commit(
                repository=target_config.repository,
                branch=target_config.branch,
                expected_base_sha=current_head,
                files=dict(artifact_bytes),
                commit_message=plan.commit_message,
                force=False,
            )
            break
        except TransientTransportError:
            if attempts >= max_attempts:
                raise ReleaseError(
                    "Atomic deployment failed after exhausting transient retries.",
                    code="DEPLOYMENT_TRANSPORT_FAILED",
                ) from None
            continue
        except AmbiguousTransportError:
            auth_head = transport.read_head_commit(target_config.repository, target_config.branch)
            if auth_head == planned_commit_sha:
                landed_sha = auth_head
                status = "reconciled"
                break
            raise ReleaseError(
                "Ambiguous deployment timeout; target commit did not land.",
                code="DEPLOYMENT_AMBIGUOUS",
            ) from None

    assert landed_sha is not None
    if landed_sha != planned_commit_sha:
        raise ReleaseError(
            "External transport returned a commit SHA contradicting the authenticated plan.",
            code="DEPLOYMENT_COMMIT_MISMATCH",
        )

    verifying = transition_release_state(
        deploying,
        ReleaseTransitionEvent(
            event_id=verify_event_id,
            release_id=release_id,
            expected_revision=deploying.revision,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=evaluation_time,
            actor=actor,
            reason=f"Atomic commit {landed_sha} landed; awaiting independent verification",
        ),
    )
    try:
        persistence.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=snap_deploying.revision + 1,
                updated_at=evaluation_time,
                pending_release_id=snap_deploying.pending_release_id,
                last_verified_release_id=snap_deploying.last_verified_release_id,
                recovery_required=snap_deploying.recovery_required,
                recovery_reason=snap_deploying.recovery_reason,
                manifests=dict(snap_deploying.manifests),
                lifecycles={**snap_deploying.lifecycles, release_id: verifying},
                approvals=dict(snap_deploying.approvals),
                receipts=dict(snap_deploying.receipts),
            ),
            expected_store_revision=snap_deploying.revision,
            evaluation_time=evaluation_time,
            for_production=False,
        )
    except (StorageError, ReleaseError, StaleRevisionError) as exc:
        raise ReleaseError(
            f"External commit '{landed_sha}' succeeded but VERIFYING persistence failed; "
            f"reconcile deployment '{deployment_identifier}'.",
            code="DEPLOYMENT_PERSISTENCE_FAILED_AFTER_WRITE",
        ) from exc

    return DeploymentExecutionResult(
        release_id=release_id,
        deployment_identifier=deployment_identifier,
        repository=target_config.repository,
        branch=target_config.branch,
        deployment_target=target_config.deployment_target,
        base_commit_sha=current_head,
        target_commit_sha=landed_sha,
        plan_digest=plan.plan_digest,
        status=status,
        persisted_state=ReleaseState.VERIFYING,
        attempts_used=attempts,
        transport_kind=transport.transport_kind,
        hosting_atomicity_verified=False,
    )

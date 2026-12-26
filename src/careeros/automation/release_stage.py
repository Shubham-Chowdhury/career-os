"""Authenticated candidate-to-release & forward-rollback integration (`Prompt 016-D2`).

Connects genuine authoritative candidate preparation and candidate-bound browser QA to:
  1. Explicit deterministic `cand_<16hex> -> rel_<16hex>` identity binding.
  2. Re-validated vault state, PDF/DOCX bytes, canonical PortfolioContent, and final QAReport.
  3. Authenticated synthetic QA execution receipt and owner approval through
     `AuthenticatedReleasePersistence` (starting at `DRAFT -> VALIDATING -> AWAITING_APPROVAL`).
  4. Native Git preparation binding and exact-CAS deployment via `MockGitHubNativeTransport`.
  5. Byte-level HTTP verification backed by landed mock commit bytes (never echoed digests).
  6. Atomic `PUBLISHED` finalization and `last_verified_release_id` advancement.
  7. Independent second candidate, post-deployment HTTP failure, and forward-only `RESTORED`
     rollback preserving unrelated presentation files and `last_verified_release_id`.

Synthetic qualification only: `for_production=True` always fails closed.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Final, Literal

from pydantic import Field, StrictBool, StrictStr

from careeros.automation.browser_stage import finalize_candidate_browser_qa
from careeros.automation.candidate import AuthoritativeCandidatePreparationResult
from careeros.errors import ReleaseError
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel
from careeros.portfolio.models import DEFAULT_CONTENT_PATH, DEFAULT_PUBLIC_CV_PATH
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QAGateStatus,
    QAReport,
    TrustedExecutionReceipt,
    verify_report_binding,
    verify_trusted_qa_report,
)
from careeros.release.approval import (
    AuthorizationPayloadContext,
    NativeDeploymentPreparationBinding,
    ReleaseApprovalPolicy,
    ReleaseApprovalSubmission,
    TrustedAuthorizationContext,
    authorize_approval_transition,
    authorize_deployment_transition,
    compute_approval_digest,
    compute_authorization_payload_digest,
    compute_native_preparation_binding_digest,
)
from careeros.release.deployment import (
    DeploymentTargetConfig,
    build_deployment_plan,
    execute_native_atomic_deployment,
)
from careeros.release.http_verify import (
    HttpResponse,
    HttpVerificationOutcome,
    HttpVerificationTarget,
    verify_deployed_artifacts_http,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    compute_manifest_digest,
    sha256_bytes,
)
from careeros.release.persistence import (
    AuthenticatedReleasePersistence,
    PersistenceAuthorizationContext,
)
from careeros.release.provider import MockGitHubNativeTransport, is_valid_git_oid
from careeros.release.publication import publish_verified_release
from careeros.release.receipts import (
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
    HmacReceiptVerifierAdapter,
    SigningKeyPolicy,
)
from careeros.release.rollback import (
    RollbackAuthorizationBinding,
    compute_rollback_authorization_digest,
    execute_forward_rollback,
    finalize_rollback_recovery,
)
from careeros.release.state_machine import (
    RecoveryPayloadContext,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import build_release_store_snapshot
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    SyntheticDeploymentVerifier,
    SyntheticRecoveryVerifier,
    compute_recovery_verification_digest,
)
from careeros.vault.store import VaultStorage

_CAND_ID_RE: Final[re.Pattern[str]] = re.compile(r"^cand_([0-9a-f]{16})$")
_SYNTH_OWNER_APPROVER: Final[str] = "owner_synthetic"
_SYNTH_POLICY_VERSION: Final[str] = "1.0.0"
_SYNTH_QA_EXEC_ISSUER: Final[str] = "synth_qa_exec_issuer"
_SYNTH_RELEASE_ISSUER: Final[str] = "synth_release_issuer"
_SYNTH_HTTP_VERIFIER_ID: Final[str] = "synth_http_verifier"
_SYNTH_RECOVERY_ISSUER: Final[str] = "synth_recovery_issuer"
_SYNTH_KEY_QA_EXEC: Final[str] = "k_qa_exec_v1"
_SYNTH_KEY_RELEASE: Final[str] = "k_rel_auth_v1"
_SYNTH_KEY_DEP_VER: Final[str] = "k_dep_ver_v1"
_SYNTH_KEY_REC_VER: Final[str] = "k_rec_ver_v1"


def derive_release_id_from_candidate_id(candidate_id: str) -> str:
    """Deterministically map verified browser candidate `cand_<16hex>` to `rel_<16hex>`."""
    match = _CAND_ID_RE.fullmatch(candidate_id)
    if match is None:
        raise ReleaseError(
            "Invalid verified browser candidate ID format.",
            code="CANDIDATE_ID_INVALID",
        )
    return f"rel_{match.group(1)}"


class CandidateReleaseIdentityBinding(StrictBaseModel):
    """Explicit immutable mapping linking browser candidate ID to release ID and QA digest."""

    browser_candidate_id: Annotated[str, Field(pattern=r"^cand_[0-9a-f]{16}$")]
    release_id: Annotated[str, Field(pattern=r"^rel_[0-9a-f]{16}$")]
    snapshot_digest: Sha256Digest
    source_revision: NonEmptyStr = Field(max_length=128)
    portfolio_content_digest: Sha256Digest
    cv_pdf_digest: Sha256Digest
    original_core_qa_report_digest: Sha256Digest
    final_qa_report_digest: Sha256Digest


class SyntheticReleaseAuthorities:
    """Independently constrained synthetic signing authorities (never production secrets)."""

    def __init__(self) -> None:
        self.qa_authority = HmacReceiptAuthority(
            {_SYNTH_KEY_QA_EXEC: hashlib.sha256(b"careeros-synth-qa-exec-016d2").digest()},
            key_policies={
                _SYNTH_KEY_QA_EXEC: SigningKeyPolicy(
                    key_id=_SYNTH_KEY_QA_EXEC,
                    authorized_issuers=frozenset({_SYNTH_QA_EXEC_ISSUER}),
                    authorized_purposes=frozenset({"qa_execution"}),
                )
            },
        )
        self.release_authority = HmacReceiptAuthority(
            {
                _SYNTH_KEY_RELEASE: hashlib.sha256(b"careeros-synth-rel-auth-016d2").digest(),
                _SYNTH_KEY_DEP_VER: hashlib.sha256(b"careeros-synth-dep-ver-016d2").digest(),
                _SYNTH_KEY_REC_VER: hashlib.sha256(b"careeros-synth-rec-ver-016d2").digest(),
            },
            key_policies={
                _SYNTH_KEY_RELEASE: SigningKeyPolicy(
                    key_id=_SYNTH_KEY_RELEASE,
                    authorized_issuers=frozenset({_SYNTH_RELEASE_ISSUER}),
                    authorized_purposes=frozenset({"release_approval", "deployment_authorization"}),
                ),
                _SYNTH_KEY_DEP_VER: SigningKeyPolicy(
                    key_id=_SYNTH_KEY_DEP_VER,
                    authorized_issuers=frozenset({_SYNTH_HTTP_VERIFIER_ID}),
                    authorized_purposes=frozenset({"deployment_verification"}),
                ),
                _SYNTH_KEY_REC_VER: SigningKeyPolicy(
                    key_id=_SYNTH_KEY_REC_VER,
                    authorized_issuers=frozenset({_SYNTH_RECOVERY_ISSUER}),
                    authorized_purposes=frozenset({"recovery_verification"}),
                ),
            },
        )


class SyntheticApprovalIssuerVerifier:
    """Trusted synthetic approval issuer verifier matching exact release binding."""

    def __init__(self, *, allowed_approver: str = _SYNTH_OWNER_APPROVER, accept: bool = True):
        self._allowed_approver = allowed_approver
        self._accept = accept

    def verify_approval_issuer(
        self,
        approval: ReleaseApprovalSubmission,
        *,
        expected_binding: CandidateApprovalBinding,
    ) -> bool:
        if not self._accept:
            return False
        if approval.evidence_classification != "synthetic":
            return False
        if approval.approver != self._allowed_approver:
            return False
        return (
            approval.release_id == expected_binding.release_id
            and approval.input_snapshot_digest == expected_binding.input_snapshot_digest
            and approval.expected_portfolio_revision == expected_binding.expected_portfolio_revision
            and approval.approved_content_digest == expected_binding.approved_content_digest
            and approval.cv_pdf_digest == expected_binding.cv_pdf_digest
            and approval.qa_report_digest == expected_binding.qa_report_digest
        )


class SyntheticPriorContentAuthorizer:
    """Explicit synthetic prior-content public authorization check for rollback."""

    def __init__(self, *, authorized: bool = True) -> None:
        self._authorized = authorized

    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool:
        del prior_release_id, prior_binding
        return self._authorized


class NativeCommitHttpTransport:
    """Synthetic HTTP GET transport reading actual landed bytes from `MockGitHubNativeTransport`.

    Never echoes caller-supplied expected digests. Supports controlled post-deployment HTTP
    failure injection to exercise rollback after a valid deployment lands.
    """

    def __init__(
        self,
        *,
        provider: MockGitHubNativeTransport,
        repository: str,
        branch: str,
        content_repo_path: str,
        content_url_path: str,
        cv_repo_path: str,
        cv_url_path: str,
        active_deployment_id: str,
        fail_cv_status: int | None = None,
        corrupt_content_bytes: bool = False,
    ) -> None:
        self._provider = provider
        self._repository = repository
        self._branch = branch
        self._content_repo_path = content_repo_path
        self._content_url_path = content_url_path
        self._cv_repo_path = cv_repo_path
        self._cv_url_path = cv_url_path
        self._active_deployment_id = active_deployment_id
        self._fail_cv_status = fail_cv_status
        self._corrupt_content_bytes = corrupt_content_bytes

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]:
        return "synthetic"

    def fetch(
        self,
        *,
        url: str,
        headers: dict[str, str],
        timeout_seconds: float,
        max_bytes: int,
    ) -> HttpResponse:
        del headers, timeout_seconds, max_bytes
        head_sha = self._provider.read_head_commit(self._repository, self._branch)
        if url.endswith(self._content_url_path):
            raw = self._provider.read_file(head_sha, self._content_repo_path)
            if raw is None:
                return HttpResponse(status_code=404, body=b"", final_url=url)
            if self._corrupt_content_bytes:
                raw = b'{"corrupted":true}'
            return HttpResponse(
                status_code=200,
                body=raw,
                headers={"Content-Type": "application/json"},
                final_url=url,
            )
        if url.endswith(self._cv_url_path):
            if self._fail_cv_status is not None:
                return HttpResponse(status_code=self._fail_cv_status, body=b"", final_url=url)
            raw = self._provider.read_file(head_sha, self._cv_repo_path)
            if raw is None:
                return HttpResponse(status_code=404, body=b"", final_url=url)
            return HttpResponse(
                status_code=200,
                body=raw,
                headers={"Content-Type": "application/pdf"},
                final_url=url,
            )
        return HttpResponse(
            status_code=200,
            body=b"<html><body>Synthetic verified site</body></html>",
            headers={
                "Content-Type": "text/html; charset=utf-8",
                "x-careeros-deployment-id": self._active_deployment_id,
                "x-careeros-commit-sha": head_sha,
            },
            final_url=url,
        )


class CandidateReleaseHandoff(StrictBaseModel):
    """Verified handoff from genuine candidate + browser QA to immutable release contracts."""

    identity: CandidateReleaseIdentityBinding
    binding: CandidateApprovalBinding
    manifest: ReleaseManifestV2
    final_qa_report: QAReport
    artifact_bytes: dict[StrictStr, bytes]
    content_repo_path: NonEmptyStr
    cv_repo_path: NonEmptyStr
    cv_url_path: NonEmptyStr
    original_core_qa_release_ready: StrictBool = False
    final_qa_release_ready: StrictBool = True
    production_publishing_enabled: StrictBool = False


class CandidateReleaseOutcome(StrictBaseModel):
    """Outcome of authenticated candidate approval, native deploy, HTTP verify & publish."""

    status: Literal["published", "verification_failed", "blocked"]
    identity: CandidateReleaseIdentityBinding | None = None
    qa_execution_receipt_id: StrictStr | None = None
    approval_receipt_id: StrictStr | None = None
    deployment_authorization_receipt_id: StrictStr | None = None
    verification_receipt_id: StrictStr | None = None
    deployment_identifier: StrictStr | None = None
    base_commit_sha: StrictStr | None = None
    target_commit_sha: StrictStr | None = None
    persisted_state: ReleaseState | None = None
    last_verified_release_id: StrictStr | None = None
    http_verified: StrictBool = False
    http_errors: tuple[StrictStr, ...] = ()
    blockers: tuple[StrictStr, ...] = ()
    production_publishing_enabled: StrictBool = False


class CandidateRollbackOutcome(StrictBaseModel):
    """Outcome of authenticated forward-only rollback and restored-byte verification."""

    status: Literal["restored", "recovery_required", "blocked"]
    failing_release_id: StrictStr | None = None
    prior_release_id: StrictStr | None = None
    original_prior_commit_sha: StrictStr | None = None
    failing_commit_sha: StrictStr | None = None
    rollback_commit_sha: StrictStr | None = None
    rollback_tree_sha: StrictStr | None = None
    rollback_authorization_receipt_id: StrictStr | None = None
    recovery_receipt_id: StrictStr | None = None
    persisted_state: ReleaseState | None = None
    last_verified_release_id: StrictStr | None = None
    unrelated_presentation_preserved: StrictBool = False
    blockers: tuple[StrictStr, ...] = ()
    production_publishing_enabled: StrictBool = False


def build_candidate_release_binding(
    prep_result: AuthoritativeCandidatePreparationResult,
    *,
    vault_storage: VaultStorage,
    expected_portfolio_source_revision: str,
    browser_report: dict[str, object],
    expected_html_digest: str,
    expected_content_bytes_digest: str,
    screenshot_dir: Path | None,
    evaluation_time: datetime,
    previous_release_id: str | None = None,
    content_repo_path: str = DEFAULT_CONTENT_PATH,
    cv_repo_path: str = DEFAULT_PUBLIC_CV_PATH,
    expected_browser_candidate_id: str | None = None,
    expected_release_id: str | None = None,
    for_production: bool = True,
) -> tuple[CandidateReleaseHandoff | None, list[str]]:
    """Re-verify candidate, bytes, and raw browser evidence, returning immutable release handoff."""
    if for_production:
        return None, ["production_publishing_disabled"]
    if not is_valid_git_oid(expected_portfolio_source_revision):
        return None, ["portfolio_source_revision_not_git_oid"]

    if prep_result.qa_report is None:
        return None, ["core_qa_report_missing"]
    if prep_result.qa_report.release_ready:
        return None, ["core_qa_must_not_be_release_ready"]
    orig_core_digest = prep_result.qa_report.report_digest

    # Reconstruct the verified final report through the existing browser finalization boundary.
    stage_res = finalize_candidate_browser_qa(
        prep_result,
        vault_storage=vault_storage,
        expected_portfolio_source_revision=expected_portfolio_source_revision,
        browser_report=browser_report,
        expected_html_digest=expected_html_digest,
        expected_content_bytes_digest=expected_content_bytes_digest,
        evaluation_time=evaluation_time,
        screenshot_dir=screenshot_dir,
    )
    if stage_res.status != "synthetic_qa_complete" or stage_res.final_qa_report is None:
        return None, list(stage_res.blockers) or ["browser_qa_finalization_failed"]
    if stage_res.candidate_id is None:
        return None, ["browser_candidate_id_missing"]

    final_qa = stage_res.final_qa_report
    if final_qa.evidence_classification != "synthetic":
        return None, ["non_synthetic_qa_not_supported"]
    if not final_qa.release_ready or stage_res.original_core_qa_release_ready:
        return None, ["qa_release_ready_invariant_violated"]

    ok_bind, bind_errs = verify_report_binding(final_qa, prep_result.qa_report.bindings)
    if not ok_bind:
        return None, bind_errs

    gate_map = {g.gate_id: g for g in final_qa.gates}
    for gid in (*REQUIRED_CORE_GATE_IDS, *REQUIRED_BROWSER_GATE_IDS):
        if gid not in gate_map or gate_map[gid].status != QAGateStatus.PASS:
            return None, [f"required_gate_not_passing:{gid}"]

    browser_cid = stage_res.candidate_id
    if expected_browser_candidate_id is not None and browser_cid != expected_browser_candidate_id:
        return None, ["browser_candidate_id_mismatch"]

    release_id = derive_release_id_from_candidate_id(browser_cid)
    if expected_release_id is not None and release_id != expected_release_id:
        return None, ["release_id_mismatch"]

    content = prep_result.portfolio_content
    pdf_bytes = prep_result.pdf_bytes
    docx_bytes = prep_result.docx_bytes
    render_res = prep_result.cv_render_result
    handoff = prep_result.handoff
    if (
        content is None
        or not pdf_bytes
        or not docx_bytes
        or render_res is None
        or handoff is None
        or content.public_cv is None
    ):
        return None, ["candidate_artifacts_or_metadata_missing"]

    # DOCX remains privately verified; only public content JSON and public PDF are deployable.
    content_bytes = content.canonical_json().encode("utf-8")
    actual_pdf_sha = sha256_bytes(pdf_bytes)
    actual_content_bytes_sha = sha256_bytes(content_bytes)
    if actual_pdf_sha != handoff.cv_pdf_digest:
        return None, ["cv_pdf_digest_mismatch"]
    if sha256_bytes(docx_bytes) != handoff.cv_docx_digest:
        return None, ["cv_docx_digest_mismatch"]
    if actual_content_bytes_sha != handoff.portfolio_content_bytes_digest:
        return None, ["portfolio_content_bytes_digest_mismatch"]

    public_assets: dict[str, Sha256Digest] = {
        content_repo_path: actual_content_bytes_sha,
        cv_repo_path: actual_pdf_sha,
    }
    artifact_bytes: dict[str, bytes] = {
        content_repo_path: content_bytes,
        cv_repo_path: pdf_bytes,
    }
    tool_versions: dict[str, str] = {
        "careeros_template_id": render_res.template_id,
        "careeros_template_version": render_res.template_version,
    }
    for art in render_res.artifacts:
        if art.format.value == "pdf":
            tool_versions["pdf_tool"] = f"{art.tool_name}:{art.tool_version}"
        elif art.format.value == "docx":
            tool_versions["docx_tool"] = f"{art.tool_name}:{art.tool_version}"

    binding = CandidateApprovalBinding(
        release_id=release_id,
        previous_release_id=previous_release_id,
        input_snapshot_digest=handoff.snapshot_digest,
        expected_portfolio_revision=expected_portfolio_source_revision,
        approved_content_digest=content.compute_digest(),
        cv_pdf_digest=actual_pdf_sha,
        public_asset_digests=dict(sorted(public_assets.items())),
        rendering_tool_versions=dict(sorted(tool_versions.items())),
        qa_report_digest=final_qa.report_digest,
        evidence_classification="synthetic",
    )
    identity = CandidateReleaseIdentityBinding(
        browser_candidate_id=browser_cid,
        release_id=release_id,
        snapshot_digest=handoff.snapshot_digest,
        source_revision=expected_portfolio_source_revision,
        portfolio_content_digest=content.compute_digest(),
        cv_pdf_digest=actual_pdf_sha,
        original_core_qa_report_digest=orig_core_digest,
        final_qa_report_digest=final_qa.report_digest,
    )
    manifest_draft = ReleaseManifestV2(
        release_id=release_id,
        previous_release_id=previous_release_id,
        input_snapshot_digest=handoff.snapshot_digest,
        expected_portfolio_revision=expected_portfolio_source_revision,
        approved_content_digest=content.compute_digest(),
        cv_pdf_digest=actual_pdf_sha,
        public_asset_digests=dict(sorted(public_assets.items())),
        rendering_tool_versions=dict(sorted(tool_versions.items())),
        validation_results={
            g.gate_id: g.status.value for g in sorted(final_qa.gates, key=lambda x: x.gate_id)
        },
        manifest_digest=None,
    )
    manifest = manifest_draft.model_copy(
        update={"manifest_digest": compute_manifest_digest(manifest_draft)}
    )
    cv_url_path = "/" + content.public_cv.download_path.lstrip("/")
    return (
        CandidateReleaseHandoff(
            identity=identity,
            binding=binding,
            manifest=manifest,
            final_qa_report=final_qa,
            artifact_bytes=artifact_bytes,
            content_repo_path=content_repo_path,
            cv_repo_path=cv_repo_path,
            cv_url_path=cv_url_path,
            original_core_qa_release_ready=False,
            final_qa_release_ready=True,
            production_publishing_enabled=False,
        ),
        [],
    )


def execute_authenticated_candidate_release(
    *,
    handoff: CandidateReleaseHandoff,
    persistence: AuthenticatedReleasePersistence,
    transport: MockGitHubNativeTransport,
    target_config: DeploymentTargetConfig,
    authorities: SyntheticReleaseAuthorities,
    evaluation_time: datetime,
    deployment_identifier: str,
    event_prefix: str = "evt",
    approval_id: str | None = None,
    approval_override: ReleaseApprovalSubmission | None = None,
    approval_verifier: SyntheticApprovalIssuerVerifier | None = None,
    qa_receipt_override: tuple[TrustedExecutionReceipt, AuthenticatedReceiptEnvelope] | None = None,
    native_prep_digest_override: Sha256Digest | None = None,
    http_fail_cv_status: int | None = None,
    http_corrupt_content: bool = False,
    for_production: bool = True,
) -> CandidateReleaseOutcome:
    """Execute DRAFT -> VALIDATING -> AWAITING_APPROVAL -> APPROVED -> DEPLOYING -> VERIFYING.

    Publishes only when independent HTTP verification backed by landed mock commit bytes passes.
    """
    if for_production:
        raise ReleaseError(
            "Production release execution is disabled until Phase 8.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    rel_id = handoff.identity.release_id
    bnd = handoff.binding
    final_qa = handoff.final_qa_report
    derived_rel = derive_release_id_from_candidate_id(handoff.identity.browser_candidate_id)
    if derived_rel != rel_id or rel_id != bnd.release_id:
        return CandidateReleaseOutcome(
            status="blocked",
            identity=handoff.identity,
            blockers=("candidate_release_identity_mismatch",),
        )

    # 1. Authenticate synthetic QA execution receipt (scoped to derived release ID).
    if qa_receipt_override is not None:
        exec_receipt, qa_env = qa_receipt_override
    else:
        exec_id = f"exec_{rel_id.removeprefix('rel_')}"
        qa_env = authorities.qa_authority.issue_receipt(
            receipt_id=f"rcpt_qa_{rel_id.removeprefix('rel_')}",
            purpose="qa_execution",
            issuer_id=_SYNTH_QA_EXEC_ISSUER,
            key_id=_SYNTH_KEY_QA_EXEC,
            release_id=rel_id,
            payload_digest=final_qa.report_digest,
            evidence_classification="synthetic",
            issued_at=evaluation_time,
            expires_at=evaluation_time + timedelta(hours=2),
        )
        exec_receipt = TrustedExecutionReceipt(
            execution_id=exec_id,
            report_digest=final_qa.report_digest,
            snapshot_digest=final_qa.bindings.snapshot_digest,
            candidate_id=rel_id,
            evidence_classification="synthetic",
            verifier_kind="independent_reexecution",
            verified_at=evaluation_time,
        )

    qa_verifier = HmacReceiptVerifierAdapter(
        authority=authorities.qa_authority,
        envelope=qa_env,
        expected_issuer_id=_SYNTH_QA_EXEC_ISSUER,
        expected_release_id=rel_id,
        evaluation_time=evaluation_time,
        allow_synthetic=True,
    )
    ok_qa, qa_errs = verify_trusted_qa_report(
        final_qa,
        expected_bindings=final_qa.bindings,
        execution_receipt=exec_receipt,
        receipt_verifier=qa_verifier,
        expected_candidate_id=rel_id,
        allow_synthetic=True,
    )
    if not ok_qa:
        return CandidateReleaseOutcome(
            status="blocked",
            identity=handoff.identity,
            blockers=tuple(qa_errs),
        )

    # 2. Initialize DRAFT -> VALIDATING -> AWAITING_APPROVAL in durable persistence first.
    draft = create_draft_release(candidate_binding=bnd, created_at=evaluation_time)
    validating = transition_release_state(
        draft,
        ReleaseTransitionEvent(
            event_id=f"{event_prefix}_val_{rel_id}",
            release_id=rel_id,
            expected_revision=0,
            from_state=ReleaseState.DRAFT,
            to_state=ReleaseState.VALIDATING,
            occurred_at=evaluation_time,
            actor="system_orchestrator",
            reason="Candidate release validation started",
        ),
    )
    awaiting = transition_release_state(
        validating,
        ReleaseTransitionEvent(
            event_id=f"{event_prefix}_await_{rel_id}",
            release_id=rel_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=evaluation_time,
            actor="system_orchestrator",
            reason="Synthetic candidate QA passed; awaiting owner approval",
        ),
    )
    snap0 = persistence.load_snapshot()
    snap_await = persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap0.revision + 1,
            updated_at=evaluation_time,
            pending_release_id=rel_id,
            last_verified_release_id=snap0.last_verified_release_id,
            recovery_required=snap0.recovery_required,
            recovery_reason=snap0.recovery_reason,
            manifests=dict(snap0.manifests),
            lifecycles={**snap0.lifecycles, rel_id: awaiting},
            approvals=dict(snap0.approvals),
            receipts=dict(snap0.receipts),
        ),
        expected_store_revision=snap0.revision,
        evaluation_time=evaluation_time,
        for_production=False,
    )

    # 3. Authenticate explicit synthetic owner approval -> APPROVED.
    eff_appr_id = approval_id or f"appr_{rel_id.removeprefix('rel_')}"
    approval = approval_override or ReleaseApprovalSubmission(
        approval_id=eff_appr_id,
        release_id=rel_id,
        approver=_SYNTH_OWNER_APPROVER,
        decision="approved",
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=dict(sorted(bnd.public_asset_digests.items())),
        qa_report_digest=bnd.qa_report_digest,
        approved_at=evaluation_time,
        evidence_classification="synthetic",
    )
    eff_policy = ReleaseApprovalPolicy(
        manual_approval_required=True,
        allowed_approvers=frozenset({_SYNTH_OWNER_APPROVER}),
        require_production_qa=False,
        allowed_deployment_targets=frozenset({target_config.deployment_target}),
    )
    eff_appr_verifier = approval_verifier or SyntheticApprovalIssuerVerifier()
    auth_ctx = TrustedAuthorizationContext(
        evaluation_time=evaluation_time,
        policy_version=_SYNTH_POLICY_VERSION,
        designated_cv_path=handoff.cv_repo_path,
        designated_content_path=handoff.content_repo_path,
        expected_deployment_target=target_config.deployment_target,
    )
    appr_event = ReleaseTransitionEvent(
        event_id=f"{event_prefix}_appr_{rel_id}",
        release_id=rel_id,
        expected_revision=awaiting.revision,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        occurred_at=evaluation_time,
        actor=approval.approver,
        reason="Explicit synthetic owner approval",
    )
    appr_event_digest = compute_event_payload_digest(appr_event)
    appr_token, appr_errs = authorize_approval_transition(
        binding=bnd,
        current_state=awaiting.state,
        current_portfolio_revision=transport.read_head_commit(
            target_config.repository, target_config.branch
        ),
        qa_report=final_qa,
        approval=approval,
        policy=eff_policy,
        issuer_verifier=eff_appr_verifier,
        expected_qa_bindings=final_qa.bindings,
        execution_receipt=exec_receipt,
        receipt_verifier=qa_verifier,
        artifact_bytes=handoff.artifact_bytes,
        authority=authorities.release_authority,
        key_id=_SYNTH_KEY_RELEASE,
        issuer_id=_SYNTH_RELEASE_ISSUER,
        auth_context=auth_ctx,
        expected_lifecycle_revision=awaiting.revision,
        event_digest=appr_event_digest,
        expected_content_bytes=handoff.artifact_bytes[handoff.content_repo_path],
        for_production=False,
    )
    if appr_errs or appr_token is None:
        return CandidateReleaseOutcome(
            status="blocked",
            identity=handoff.identity,
            qa_execution_receipt_id=qa_env.receipt_id,
            persisted_state=awaiting.state,
            last_verified_release_id=snap_await.last_verified_release_id,
            blockers=tuple(appr_errs),
        )

    approved = transition_release_state(
        awaiting,
        appr_event,
        approval_authorization=appr_token,
        receipt_authority=authorities.release_authority,
        expected_issuer_id=_SYNTH_RELEASE_ISSUER,
        expected_payload_digest=appr_token.expected_payload_digest,
        trusted_evaluation_time=evaluation_time,
    )
    appr_env = appr_token.receipt_envelope
    snap_appr = persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap_await.revision + 1,
            updated_at=evaluation_time,
            pending_release_id=rel_id,
            last_verified_release_id=snap_await.last_verified_release_id,
            recovery_required=snap_await.recovery_required,
            recovery_reason=snap_await.recovery_reason,
            manifests=dict(snap_await.manifests),
            lifecycles={**snap_await.lifecycles, rel_id: approved},
            approvals={**snap_await.approvals, approval.approval_id: approval},
            receipts={**snap_await.receipts, appr_env.receipt_id: appr_env},
        ),
        expected_store_revision=snap_await.revision,
        evaluation_time=evaluation_time,
        for_production=False,
        authorization_context=PersistenceAuthorizationContext(
            approval_id=approval.approval_id,
            qa_report_digest=final_qa.report_digest,
            qa_receipt_execution_id=exec_receipt.execution_id,
            policy_version=_SYNTH_POLICY_VERSION,
        ),
        expected_approval_payload_digest=appr_token.expected_payload_digest,
    )

    # 4. Prepare provider-native commit and issue deployment authorization bound to prep digest.
    current_head = transport.read_head_commit(target_config.repository, target_config.branch)
    existing_paths = transport.read_tree_paths(target_config.repository, current_head)
    plan = build_deployment_plan(
        binding=bnd,
        target_config=target_config,
        deployment_identifier=deployment_identifier,
        current_head_sha=current_head,
        existing_tree_paths=existing_paths,
        artifact_bytes=handoff.artifact_bytes,
    )
    prepared = transport.prepare_native_commit(
        repository=target_config.repository,
        branch=target_config.branch,
        base_commit_sha=current_head,
        files=dict(handoff.artifact_bytes),
        commit_message=plan.commit_message,
        plan_digest=plan.plan_digest,
    )
    native_prep_digest = native_prep_digest_override or compute_native_preparation_binding_digest(
        NativeDeploymentPreparationBinding(
            repository=prepared.repository,
            branch=prepared.branch,
            qualified_ref=prepared.qualified_ref,
            base_commit_sha=prepared.base_commit_sha,
            prepared_commit_sha=prepared.prepared_commit_sha,
            prepared_tree_sha=prepared.prepared_tree_sha,
            deployment_plan_digest=plan.plan_digest,
            artifact_digests=dict(sorted(plan.artifact_digests.items())),
            release_id=rel_id,
            deployment_identifier=deployment_identifier,
        )
    )
    dep_event = ReleaseTransitionEvent(
        event_id=f"{event_prefix}_dep_{rel_id}",
        release_id=rel_id,
        expected_revision=approved.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=evaluation_time,
        actor="system_orchestrator",
        reason=f"Authorized native deployment {deployment_identifier}",
        deployment_target=target_config.deployment_target,
        deployment_identifier=deployment_identifier,
        target_commit_sha=prepared.prepared_commit_sha,
    )
    appr_payload_digest = compute_authorization_payload_digest(
        _approval_op_context(
            release_id=rel_id,
            binding=bnd,
            approval=approval,
            qa_report_digest=final_qa.report_digest,
            qa_receipt_execution_id=exec_receipt.execution_id,
            expected_lifecycle_revision=awaiting.revision,
            event_digest=appr_event_digest,
        )
    )
    dep_token, dep_errs = authorize_deployment_transition(
        binding=bnd,
        current_state=approved.state,
        current_portfolio_revision=current_head,
        deployment_target=target_config.deployment_target,
        approval_envelope=appr_env,
        original_approval=approval,
        approval_issuer_verifier=eff_appr_verifier,
        qa_report=final_qa,
        expected_qa_bindings=final_qa.bindings,
        execution_receipt=exec_receipt,
        receipt_verifier=qa_verifier,
        artifact_bytes=handoff.artifact_bytes,
        policy=eff_policy,
        authority=authorities.release_authority,
        expected_issuer_id=_SYNTH_RELEASE_ISSUER,
        key_id=_SYNTH_KEY_RELEASE,
        auth_context=auth_ctx,
        expected_lifecycle_revision=approved.revision,
        deployment_identifier=deployment_identifier,
        event_digest=compute_event_payload_digest(dep_event),
        expected_approval_payload_digest=appr_payload_digest,
        expected_content_bytes=handoff.artifact_bytes[handoff.content_repo_path],
        native_preparation_digest=native_prep_digest,
        for_production=False,
    )
    if dep_errs or dep_token is None:
        return CandidateReleaseOutcome(
            status="blocked",
            identity=handoff.identity,
            qa_execution_receipt_id=qa_env.receipt_id,
            approval_receipt_id=appr_env.receipt_id,
            persisted_state=approved.state,
            last_verified_release_id=snap_appr.last_verified_release_id,
            blockers=tuple(dep_errs),
        )

    dep_res = execute_native_atomic_deployment(
        persistence=persistence,
        transport=transport,
        target_config=target_config,
        release_id=rel_id,
        approval_id=approval.approval_id,
        approval_receipt_id=appr_env.receipt_id,
        qa_receipt_execution_id=exec_receipt.execution_id,
        policy_version=_SYNTH_POLICY_VERSION,
        deployment_identifier=deployment_identifier,
        artifact_bytes=handoff.artifact_bytes,
        deploy_event_id=dep_event.event_id,
        verify_event_id=f"{event_prefix}_ver_{rel_id}",
        actor="system_orchestrator",
        deploy_authorization_envelope=dep_token.receipt_envelope,
        receipt_authority=authorities.release_authority,
        expected_issuer_id=_SYNTH_RELEASE_ISSUER,
        evaluation_time=evaluation_time,
        prepared_commit=prepared,
        for_production=False,
    )

    # 5. Byte-level HTTP verification derived strictly from landed mock commit bytes.
    http_transport = NativeCommitHttpTransport(
        provider=transport,
        repository=target_config.repository,
        branch=target_config.branch,
        content_repo_path=handoff.content_repo_path,
        content_url_path="/data/content.json",
        cv_repo_path=handoff.cv_repo_path,
        cv_url_path=handoff.cv_url_path,
        active_deployment_id=deployment_identifier,
        fail_cv_status=http_fail_cv_status,
        corrupt_content_bytes=http_corrupt_content,
    )
    http_target = HttpVerificationTarget(
        portfolio_origin="https://portfolio.example.dev",
        allowed_hosts=frozenset({"portfolio.example.dev"}),
        site_path="/",
        cv_url_path=handoff.cv_url_path,
        content_url_path="/data/content.json",
        designated_cv_path=handoff.cv_repo_path,
        designated_content_path=handoff.content_repo_path,
        max_attempts=1,
    )
    http_outcome = verify_deployed_artifacts_http(
        transport=http_transport,
        target=http_target,
        expected_binding=bnd,
        expected_deployment_target=target_config.deployment_target,
        expected_deployment_identifier=deployment_identifier,
        expected_commit_sha=dep_res.target_commit_sha,
        verifier_id=_SYNTH_HTTP_VERIFIER_ID,
        evaluation_time=evaluation_time,
        for_production=False,
    )
    if not http_outcome.verified or http_outcome.evidence is None:
        latest = persistence.load_snapshot()
        return CandidateReleaseOutcome(
            status="verification_failed",
            identity=handoff.identity,
            qa_execution_receipt_id=qa_env.receipt_id,
            approval_receipt_id=appr_env.receipt_id,
            deployment_authorization_receipt_id=dep_token.receipt_envelope.receipt_id,
            deployment_identifier=deployment_identifier,
            base_commit_sha=dep_res.base_commit_sha,
            target_commit_sha=dep_res.target_commit_sha,
            persisted_state=latest.lifecycles[rel_id].state,
            last_verified_release_id=latest.last_verified_release_id,
            http_verified=False,
            http_errors=http_outcome.errors,
            production_publishing_enabled=False,
        )

    # 6. Issue authenticated verification receipt & finalize PUBLISHED.
    vr_env = authorities.release_authority.issue_receipt(
        receipt_id=f"rcpt_ver_{rel_id.removeprefix('rel_')}",
        purpose="deployment_verification",
        issuer_id=_SYNTH_HTTP_VERIFIER_ID,
        key_id=_SYNTH_KEY_DEP_VER,
        release_id=rel_id,
        payload_digest=compute_deployment_verification_digest(http_outcome.evidence),
        evidence_classification="synthetic",
        issued_at=evaluation_time,
        expires_at=evaluation_time + timedelta(hours=1),
    )
    man_draft = handoff.manifest.model_copy(
        update={
            "approval_identity_or_policy": f"{approval.approver}:{approval.approval_id}",
            "deployment_identifier": deployment_identifier,
        }
    )
    final_manifest = man_draft.model_copy(
        update={"manifest_digest": compute_manifest_digest(man_draft)}
    )
    pub_rec, pub_snap, _ = publish_verified_release(
        persistence,
        release_id=rel_id,
        event_id=f"{event_prefix}_pub_{rel_id}",
        actor="system_orchestrator",
        reason="Independent synthetic HTTP verification passed",
        manifest=final_manifest,
        deployment_verification_evidence=http_outcome.evidence,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_SYNTH_HTTP_VERIFIER_ID),
        verification_receipt_envelope=vr_env,
        receipt_authority=authorities.release_authority,
        expected_issuer_id=_SYNTH_HTTP_VERIFIER_ID,
        evaluation_time=evaluation_time,
        allow_synthetic=True,
        for_production=False,
    )
    return CandidateReleaseOutcome(
        status="published",
        identity=handoff.identity,
        qa_execution_receipt_id=qa_env.receipt_id,
        approval_receipt_id=appr_env.receipt_id,
        deployment_authorization_receipt_id=dep_token.receipt_envelope.receipt_id,
        verification_receipt_id=vr_env.receipt_id,
        deployment_identifier=deployment_identifier,
        base_commit_sha=dep_res.base_commit_sha,
        target_commit_sha=dep_res.target_commit_sha,
        persisted_state=pub_rec.state,
        last_verified_release_id=pub_snap.last_verified_release_id,
        http_verified=True,
        production_publishing_enabled=False,
    )


def _approval_op_context(
    *,
    release_id: str,
    binding: CandidateApprovalBinding,
    approval: ReleaseApprovalSubmission,
    qa_report_digest: Sha256Digest,
    qa_receipt_execution_id: str,
    expected_lifecycle_revision: int,
    event_digest: Sha256Digest,
) -> AuthorizationPayloadContext:
    return AuthorizationPayloadContext(
        purpose="release_approval",
        release_id=release_id,
        binding_digest=compute_candidate_binding_digest(binding),
        approval_id=approval.approval_id,
        approval_digest=compute_approval_digest(approval),
        qa_report_digest=qa_report_digest,
        qa_receipt_execution_id=qa_receipt_execution_id,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        expected_lifecycle_revision=expected_lifecycle_revision,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        event_digest=event_digest,
        policy_version=_SYNTH_POLICY_VERSION,
    )


def execute_authenticated_candidate_rollback(
    *,
    persistence: AuthenticatedReleasePersistence,
    transport: MockGitHubNativeTransport,
    target_config: DeploymentTargetConfig,
    authorities: SyntheticReleaseAuthorities,
    failing_release_id: str,
    incident_reference: str,
    content_repo_path: str,
    cv_repo_path: str,
    cv_url_path: str,
    preserved_presentation_paths: tuple[str, ...],
    evaluation_time: datetime,
    prior_artifact_bytes_override: dict[str, bytes] | None = None,
    recovery_evidence_override: RecoveryVerificationEvidence | None = None,
    prior_content_authorized: bool = True,
    for_production: bool = True,
) -> CandidateRollbackOutcome:
    """Resolve prior release from storage, apply forward-only rollback, and verify RESTORED."""
    if for_production:
        raise ReleaseError(
            "Production rollback execution is disabled until Phase 8.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    snap = persistence.load_snapshot()
    prior_id = snap.last_verified_release_id
    failing = snap.lifecycles.get(failing_release_id)
    if not prior_id or failing is None:
        return CandidateRollbackOutcome(
            status="blocked",
            failing_release_id=failing_release_id,
            blockers=("prior_or_failing_release_missing",),
        )
    prior_lc = snap.lifecycles[prior_id]
    prior_man = snap.manifests[prior_id]
    prior_dep = prior_lc.deployment_record
    assert prior_dep.target_commit_sha is not None
    assert prior_dep.deployment_identifier is not None
    assert prior_dep.deployment_target is not None
    assert prior_man.manifest_digest is not None

    original_prior_sha = prior_dep.target_commit_sha
    failing_head_sha = transport.read_head_commit(target_config.repository, target_config.branch)

    # Snapshot unrelated presentation bytes before rollback for preservation verification.
    before_presentation: dict[str, bytes | None] = {
        p: transport.read_file(failing_head_sha, p) for p in preserved_presentation_paths
    }

    # Read actual prior artifact bytes from the original published commit (never fabricated).
    prior_expected = dict(sorted(prior_lc.candidate_binding.public_asset_digests.items()))
    if prior_artifact_bytes_override is not None:
        prior_bytes = prior_artifact_bytes_override
    else:
        prior_bytes = {}
        for path in sorted(prior_expected):
            raw = transport.read_file(original_prior_sha, path)
            if raw is None:
                return CandidateRollbackOutcome(
                    status="blocked",
                    failing_release_id=failing_release_id,
                    prior_release_id=prior_id,
                    blockers=(f"prior_artifact_missing_in_commit:{path}",),
                )
            prior_bytes[path] = raw

    failing_paths = set(failing.candidate_binding.public_asset_digests)
    deleted_managed = tuple(sorted(failing_paths - set(prior_expected)))
    rb_plan_digest = sha256_bytes(
        f"rollback:{failing_release_id}:{prior_id}:{incident_reference}".encode()
    )
    prepared_rb = transport.prepare_native_commit(
        repository=target_config.repository,
        branch=target_config.branch,
        base_commit_sha=failing_head_sha,
        files=prior_bytes,
        commit_message=f"rollback({failing_release_id}): restore {prior_id} [{incident_reference}]",
        plan_digest=rb_plan_digest,
    )
    rb_binding = RollbackAuthorizationBinding(
        failing_release_id=failing_release_id,
        prior_release_id=prior_id,
        prior_binding_digest=compute_candidate_binding_digest(prior_lc.candidate_binding),
        prior_manifest_digest=prior_man.manifest_digest,
        original_prior_commit_sha=original_prior_sha,
        incident_reference=incident_reference,
        repository=prepared_rb.repository,
        branch=prepared_rb.branch,
        qualified_ref=prepared_rb.qualified_ref,
        expected_base_head_sha=prepared_rb.base_commit_sha,
        prepared_rollback_commit_sha=prepared_rb.prepared_commit_sha,
        prepared_rollback_tree_sha=prepared_rb.prepared_tree_sha,
        restored_artifact_digests=prior_expected,
        deleted_managed_paths=deleted_managed,
        failing_lifecycle_revision=failing.revision,
        store_revision=snap.revision,
    )
    rb_auth_env = authorities.release_authority.issue_receipt(
        receipt_id=f"rcpt_rb_{failing_release_id.removeprefix('rel_')}",
        purpose="recovery_verification",
        issuer_id=_SYNTH_RECOVERY_ISSUER,
        key_id=_SYNTH_KEY_REC_VER,
        release_id=failing_release_id,
        payload_digest=compute_rollback_authorization_digest(rb_binding),
        evidence_classification="synthetic",
        issued_at=evaluation_time,
        expires_at=evaluation_time + timedelta(hours=1),
    )
    rb_exec = execute_forward_rollback(
        persistence=persistence,
        transport=transport,
        target_config=target_config,
        failing_release_id=failing_release_id,
        incident_reference=incident_reference,
        rollback_event_id=f"evt_rb_{failing_release_id}",
        actor=_SYNTH_OWNER_APPROVER,
        prior_artifact_bytes=prior_bytes,
        prior_content_auth=SyntheticPriorContentAuthorizer(authorized=prior_content_authorized),
        prepared_rollback=prepared_rb,
        rollback_authorization_envelope=rb_auth_env,
        receipt_authority=authorities.release_authority,
        expected_issuer_id=_SYNTH_RECOVERY_ISSUER,
        evaluation_time=evaluation_time,
        allow_synthetic=True,
        for_production=False,
    )

    # Independently verify restored bytes served from the new forward rollback commit.
    http_transport = NativeCommitHttpTransport(
        provider=transport,
        repository=target_config.repository,
        branch=target_config.branch,
        content_repo_path=content_repo_path,
        content_url_path="/data/content.json",
        cv_repo_path=cv_repo_path,
        cv_url_path=cv_url_path,
        active_deployment_id=prior_dep.deployment_identifier,
    )
    http_target = HttpVerificationTarget(
        portfolio_origin="https://portfolio.example.dev",
        allowed_hosts=frozenset({"portfolio.example.dev"}),
        site_path="/",
        cv_url_path=cv_url_path,
        content_url_path="/data/content.json",
        designated_cv_path=cv_repo_path,
        designated_content_path=content_repo_path,
        require_release_identity_header=False,
        max_attempts=1,
    )
    http_res: HttpVerificationOutcome = verify_deployed_artifacts_http(
        transport=http_transport,
        target=http_target,
        expected_binding=prior_lc.candidate_binding,
        expected_deployment_target=prior_dep.deployment_target,
        expected_deployment_identifier=prior_dep.deployment_identifier,
        expected_commit_sha=rb_exec.rollback_commit_sha,
        verifier_id=_SYNTH_RECOVERY_ISSUER,
        evaluation_time=evaluation_time,
        for_production=False,
    )
    after_presentation: dict[str, bytes | None] = {
        p: transport.read_file(rb_exec.rollback_commit_sha, p) for p in preserved_presentation_paths
    }
    presentation_ok = before_presentation == after_presentation

    if recovery_evidence_override is not None:
        rec_ev: RecoveryVerificationEvidence | None = recovery_evidence_override
    elif http_res.verified and http_res.evidence is not None:
        rec_ev = RecoveryVerificationEvidence(
            failing_release_id=failing_release_id,
            prior_release_id=prior_id,
            prior_binding_digest=compute_candidate_binding_digest(prior_lc.candidate_binding),
            prior_manifest_digest=prior_man.manifest_digest,
            incident_reference=incident_reference,
            deployment_target=prior_dep.deployment_target,
            target_commit_sha=original_prior_sha,
            deployment_identifier=prior_dep.deployment_identifier,
            observed_content_digest=http_res.evidence.observed_content_digest,
            observed_cv_sha256=http_res.evidence.observed_cv_sha256,
            observed_artifact_digests=dict(http_res.evidence.observed_artifact_digests),
            site_http_status=http_res.evidence.site_http_status,
            cv_http_status=http_res.evidence.cv_http_status,
            verified_at=evaluation_time,
            evidence_classification="synthetic",
            verifier_id=_SYNTH_RECOVERY_ISSUER,
            forward_rollback_commit_sha=rb_exec.rollback_commit_sha,
            forward_rollback_tree_sha=rb_exec.rollback_tree_sha,
        )
    else:
        rec_ev = None

    snap_rb = persistence.load_snapshot()
    rb_lc = snap_rb.lifecycles[failing_release_id]
    fin_event_id = f"evt_rec_{failing_release_id}"
    rec_env: AuthenticatedReceiptEnvelope | None = None
    if rec_ev is not None:
        fin_event = ReleaseTransitionEvent(
            event_id=fin_event_id,
            release_id=failing_release_id,
            expected_revision=rb_lc.revision,
            from_state=rb_lc.state,
            to_state=ReleaseState.RESTORED,
            occurred_at=evaluation_time,
            actor=_SYNTH_OWNER_APPROVER,
            reason=f"Verified forward rollback restoration to {prior_id}",
        )
        rec_payload = compute_recovery_payload_digest(
            RecoveryPayloadContext(
                failing_release_id=failing_release_id,
                prior_release_id=prior_id,
                prior_binding_digest=compute_candidate_binding_digest(prior_lc.candidate_binding),
                prior_manifest_digest=prior_man.manifest_digest,
                recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
                event_digest=compute_event_payload_digest(fin_event),
                expected_lifecycle_revision=rb_lc.revision,
                incident_reference=incident_reference,
                deployment_target=prior_dep.deployment_target,
                deployment_identifier=prior_dep.deployment_identifier,
                target_commit_sha=original_prior_sha,
                forward_rollback_commit_sha=rb_exec.rollback_commit_sha,
                forward_rollback_tree_sha=rb_exec.rollback_tree_sha,
            )
        )
        rec_env = authorities.release_authority.issue_receipt(
            receipt_id=f"rcpt_rec_{failing_release_id.removeprefix('rel_')}",
            purpose="recovery_verification",
            issuer_id=_SYNTH_RECOVERY_ISSUER,
            key_id=_SYNTH_KEY_REC_VER,
            release_id=failing_release_id,
            payload_digest=rec_payload,
            evidence_classification="synthetic",
            issued_at=evaluation_time,
            expires_at=evaluation_time + timedelta(hours=1),
        )

    final_lc, final_snap = finalize_rollback_recovery(
        persistence=persistence,
        failing_release_id=failing_release_id,
        event_id=fin_event_id,
        operator=_SYNTH_OWNER_APPROVER,
        incident_reference=incident_reference,
        reason=f"Verified forward rollback restoration to {prior_id}",
        recovery_verification_evidence=rec_ev,
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_SYNTH_RECOVERY_ISSUER),
        recovery_receipt_envelope=rec_env,
        receipt_authority=authorities.release_authority,
        expected_issuer_id=_SYNTH_RECOVERY_ISSUER,
        evaluation_time=evaluation_time,
        prior_content_auth=SyntheticPriorContentAuthorizer(authorized=prior_content_authorized),
        rollback_commit_sha=rb_exec.rollback_commit_sha,
        rollback_tree_sha=rb_exec.rollback_tree_sha,
        allow_synthetic=True,
        for_production=False,
    )
    return CandidateRollbackOutcome(
        status="restored" if final_lc.state == ReleaseState.RESTORED else "recovery_required",
        failing_release_id=failing_release_id,
        prior_release_id=prior_id,
        original_prior_commit_sha=original_prior_sha,
        failing_commit_sha=failing_head_sha,
        rollback_commit_sha=rb_exec.rollback_commit_sha,
        rollback_tree_sha=rb_exec.rollback_tree_sha,
        rollback_authorization_receipt_id=rb_auth_env.receipt_id,
        recovery_receipt_id=rec_env.receipt_id if rec_env is not None else None,
        persisted_state=final_lc.state,
        last_verified_release_id=final_snap.last_verified_release_id,
        unrelated_presentation_preserved=presentation_ok,
        production_publishing_enabled=False,
    )

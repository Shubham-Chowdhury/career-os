"""Behavioral & integration tests for vault-backed pipeline coordination (`016-B`, `016-B1`)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from typing import Literal

import pytest

from careeros.automation.models import PipelineAction, PipelineMode, PipelineRequest
from careeros.automation.pipeline import (
    _build_synthetic_collector,
    _synthetic_fixture_qa_digest,
    execute_coordinated_pipeline,
    run_integrated_synthetic_pipeline,
)
from careeros.cli import main as cli_main
from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.collectors.transport import RateLimitedGitHubClient
from careeros.cv.models import CVAudience
from careeros.cv.render_models import CVRenderResult
from careeros.errors import ReleaseError
from careeros.knowledge.enums import PublicationDestination
from careeros.models.run import TriggerType
from careeros.portfolio.models import PortfolioCompositionResult, PortfolioContent
from careeros.release.approval import (
    AuthorizationPayloadContext,
    NativeDeploymentPreparationBinding,
    ReleaseApprovalSubmission,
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
    HttpVerificationTarget,
    verify_deployed_artifacts_http,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    DeploymentVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    compute_manifest_digest,
)
from careeros.release.persistence import (
    AuthenticatedReleasePersistence,
    PersistenceAuthorizationContext,
)
from careeros.release.provider import MockGitHubNativeTransport
from careeros.release.publication import publish_verified_release
from careeros.release.receipts import HmacReceiptAuthority, SigningKeyPolicy
from careeros.release.rollback import (
    RollbackAuthorizationBinding,
    compute_rollback_authorization_digest,
    execute_forward_rollback,
    finalize_rollback_recovery,
)
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    RecoveryPayloadContext,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import InMemoryReleaseStorage, build_release_store_snapshot
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    SyntheticDeploymentVerifier,
    SyntheticRecoveryVerifier,
    compute_recovery_verification_digest,
)
from careeros.vault.models import VaultStateBundle
from careeros.vault.store import FileVaultStorage, InMemoryVaultStorage

_T0 = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
_ORIGIN = "https://portfolio.synth.invalid"
_HOST = "portfolio.synth.invalid"
_REPO = "owner-synth/portfolio-synth"
_BRANCH = "main"
_TARGET = "portfolio_synth"
_CV_PATH = "public/cv/resume.pdf"
_CNT_PATH = "public/data/content.json"
_BASE_SHA = "a" * 40
_SNAP_SHA = f"sha256:{'5' * 64}"
_ISSUER = "synth_mode_ci"
_VERIFIER_ID = "http_verifier_mode"
_POLICY_VER = "2.0.0"
_QA_EXEC = "exec_mode_001"
_KEY = b"synthetic-32-byte-signing-key-mode-01"
_PORTFOLIO = PortfolioContent(custom_sections={"summary": "Authenticated mode fixture"})
_CNT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_CNT_CANON = _PORTFOLIO.compute_digest()
_CNT_RAW = f"sha256:{hashlib.sha256(_CNT_BYTES).hexdigest()}"
_CV_V1 = b"%PDF-1.4\n%mode-v1\n%%EOF\n"
_CV_V2 = b"%PDF-1.4\n%mode-v2\n%%EOF\n"


class _FailingRouter:
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> CollectorHttpResponse:
        del method, headers, timeout_seconds, max_response_bytes
        if "repos?per_page=100" in url:
            return CollectorHttpResponse(status_code=500, body=b'{"message":"Server Error"}')
        return CollectorHttpResponse(status_code=404, body=b'{"message":"Not Found"}')


class _ModeHttpTransport:
    def __init__(self, responses: dict[str, HttpResponse]) -> None:
        self._responses = responses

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
        return self._responses.get(url, HttpResponse(status_code=404, body=b"", final_url=url))


class _ModePriorAuth:
    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool:
        del prior_release_id, prior_binding
        return True


def _failing_collector() -> GitHubCollector:
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, collect_releases=False)
    client = RateLimitedGitHubClient.from_policy(
        transport=_FailingRouter(),
        credential=GitHubTokenCredential(
            "ghp_synthetic_fail_canary", scheme=TokenScheme.FINE_GRAINED_PAT
        ),
        policy=policy,
        sleeper=lambda _: None,
    )
    return GitHubCollector(client=client, policy=policy)


def _make_auth() -> HmacReceiptAuthority:
    return HmacReceiptAuthority(
        {"k1": _KEY},
        key_policies={
            "k1": SigningKeyPolicy(
                key_id="k1",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset(
                    {
                        "qa_execution",
                        "release_approval",
                        "deployment_authorization",
                        "deployment_verification",
                        "recovery_verification",
                    }
                ),
            )
        },
    )


def _make_candidate_and_manifest(
    rel_id: str,
    parent_sha: str,
    cv_bytes: bytes,
) -> tuple[CandidateApprovalBinding, ReleaseManifestV2, ReleaseApprovalSubmission, str]:
    cv_sha = f"sha256:{hashlib.sha256(cv_bytes).hexdigest()}"
    qa_dig = _synthetic_fixture_qa_digest(
        snapshot_digest=_SNAP_SHA,
        base_sha=parent_sha,
        content_digest=_CNT_CANON,
        cv_sha=cv_sha,
        now=_T0,
    )
    bnd = CandidateApprovalBinding(
        release_id=rel_id,
        input_snapshot_digest=_SNAP_SHA,
        expected_portfolio_revision=parent_sha,
        approved_content_digest=_CNT_CANON,
        cv_pdf_digest=cv_sha,
        public_asset_digests={_CV_PATH: cv_sha, _CNT_PATH: _CNT_RAW},
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=qa_dig,
        evidence_classification="synthetic",
    )
    base_man = ReleaseManifestV2(
        release_id=rel_id,
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=bnd.public_asset_digests,
        rendering_tool_versions=bnd.rendering_tool_versions,
        validation_results={"qa_schema_integrity": "pass"},
    )
    man = base_man.model_copy(update={"manifest_digest": compute_manifest_digest(base_man)})
    appr = ReleaseApprovalSubmission(
        approval_id=f"appr_{rel_id.removeprefix('rel_')}",
        release_id=rel_id,
        approver="owner_synth",
        decision="approved",
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=bnd.public_asset_digests,
        qa_report_digest=bnd.qa_report_digest,
        approved_at=_T0,
        evidence_classification="synthetic",
    )
    return bnd, man, appr, qa_dig


def _make_awaiting_approval_release(
    *,
    rel_id: str,
    parent_sha: str,
    cv_bytes: bytes,
    auth: HmacReceiptAuthority,
    existing: AuthenticatedReleasePersistence | None = None,
) -> tuple[
    AuthenticatedReleasePersistence,
    ReleaseManifestV2,
    ReleaseApprovalSubmission,
    str,
]:
    """Create a genuinely transitioned AWAITING_APPROVAL release with valid audit history."""
    bnd, man, appr, qa_dig = _make_candidate_and_manifest(rel_id, parent_sha, cv_bytes)
    rec = create_draft_release(candidate_binding=bnd, created_at=_T0)
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{rel_id}_e1",
            release_id=rel_id,
            expected_revision=0,
            from_state=ReleaseState.DRAFT,
            to_state=ReleaseState.VALIDATING,
            occurred_at=_T0,
            actor="job_6",
            reason="validate",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{rel_id}_e2",
            release_id=rel_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0,
            actor="job_8",
            reason="await approval",
        ),
    )
    if existing is None:
        store = InMemoryReleaseStorage(
            build_release_store_snapshot(
                revision=0,
                updated_at=_T0,
                pending_release_id=rel_id,
                manifests={rel_id: man},
                lifecycles={rel_id: rec},
            )
        )
        persistence = AuthenticatedReleasePersistence(
            store, receipt_authority=auth, expected_issuer_id=_ISSUER, allow_synthetic=True
        )
    else:
        snap = existing.load_snapshot()
        existing.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0,
                pending_release_id=rel_id,
                last_verified_release_id=snap.last_verified_release_id,
                manifests={**snap.manifests, rel_id: man},
                lifecycles={**snap.lifecycles, rel_id: rec},
                approvals=dict(snap.approvals),
                receipts=dict(snap.receipts),
            ),
            expected_store_revision=snap.revision,
            evaluation_time=_T0,
            for_production=False,
        )
        persistence = existing
    return persistence, man, appr, qa_dig


def _approve_persisted_release(
    *,
    persistence: AuthenticatedReleasePersistence,
    rel_id: str,
    appr: ReleaseApprovalSubmission,
    qa_dig: str,
    auth: HmacReceiptAuthority,
) -> str:
    """Authenticate AWAITING_APPROVAL -> APPROVED through state machine and persistence."""
    snap = persistence.load_snapshot()
    rec = snap.lifecycles[rel_id]
    bnd = rec.candidate_binding
    b_dig = compute_candidate_binding_digest(bnd)
    ev_appr = ReleaseTransitionEvent(
        event_id=f"{rel_id}_e3",
        release_id=rel_id,
        expected_revision=rec.revision,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        occurred_at=_T0,
        actor="owner_synth",
        reason="authenticated synthetic approval",
    )
    appr_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="release_approval",
            release_id=rel_id,
            binding_digest=b_dig,
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            qa_report_digest=qa_dig,
            qa_receipt_execution_id=_QA_EXEC,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            expected_lifecycle_revision=rec.revision,
            expected_portfolio_revision=bnd.expected_portfolio_revision,
            event_digest=compute_event_payload_digest(ev_appr),
            policy_version=_POLICY_VER,
        )
    )
    appr_env = auth.issue_receipt(
        receipt_id=f"rcpt_a_{rel_id.removeprefix('rel_')}",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rel_id,
        payload_digest=appr_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=2),
    )
    approved = transition_release_state(
        rec,
        ev_appr,
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=rel_id,
            binding_digest=b_dig,
            expected_payload_digest=appr_dig,
            authority_mode="simulation",
            receipt_envelope=appr_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=appr_dig,
        trusted_evaluation_time=_T0,
    )
    persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap.revision + 1,
            updated_at=_T0,
            pending_release_id=rel_id,
            last_verified_release_id=snap.last_verified_release_id,
            manifests=dict(snap.manifests),
            lifecycles={**snap.lifecycles, rel_id: approved},
            approvals={**snap.approvals, appr.approval_id: appr},
            receipts={**snap.receipts, appr_env.receipt_id: appr_env},
        ),
        expected_store_revision=snap.revision,
        evaluation_time=_T0,
        for_production=False,
        authorization_context=PersistenceAuthorizationContext(
            approval_id=appr.approval_id,
            qa_report_digest=qa_dig,
            qa_receipt_execution_id=_QA_EXEC,
            policy_version=_POLICY_VER,
        ),
    )
    return appr_env.receipt_id


def _deploy_and_optionally_publish_fixture(
    *,
    persistence: AuthenticatedReleasePersistence,
    git_tr: MockGitHubNativeTransport,
    auth: HmacReceiptAuthority,
    rel_id: str,
    dep_id: str,
    appr_id: str,
    appr_rcpt_id: str,
    qa_dig: str,
    cv_bytes: bytes,
    publish: bool,
) -> tuple[ReleaseManifestV2, str]:
    snap = persistence.load_snapshot()
    approved = snap.lifecycles[rel_id]
    bnd = approved.candidate_binding
    man = snap.manifests[rel_id]
    appr = snap.approvals[appr_id]
    arts = {_CV_PATH: cv_bytes, _CNT_PATH: _CNT_BYTES}
    cfg = DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CNT_PATH}),
        max_retries=1,
    )
    plan = build_deployment_plan(
        binding=bnd,
        target_config=cfg,
        deployment_identifier=dep_id,
        current_head_sha=bnd.expected_portfolio_revision,
        existing_tree_paths=git_tr.read_tree_paths(_REPO, bnd.expected_portfolio_revision),
        artifact_bytes=arts,
    )
    prep = git_tr.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=bnd.expected_portfolio_revision,
        files=arts,
        commit_message=plan.commit_message,
        plan_digest=plan.plan_digest,
    )
    ev_dep = ReleaseTransitionEvent(
        event_id=f"{rel_id}_e4",
        release_id=rel_id,
        expected_revision=approved.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=_T0,
        actor="job_9",
        reason=f"Authorized native deployment {dep_id}",
        deployment_target=_TARGET,
        deployment_identifier=dep_id,
        target_commit_sha=prep.prepared_commit_sha,
    )
    np_dig = compute_native_preparation_binding_digest(
        NativeDeploymentPreparationBinding(
            repository=prep.repository,
            branch=prep.branch,
            qualified_ref=prep.qualified_ref,
            base_commit_sha=prep.base_commit_sha,
            prepared_commit_sha=prep.prepared_commit_sha,
            prepared_tree_sha=prep.prepared_tree_sha,
            deployment_plan_digest=plan.plan_digest,
            artifact_digests=dict(sorted(bnd.public_asset_digests.items())),
            release_id=rel_id,
            deployment_identifier=dep_id,
        )
    )
    dep_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="deployment_authorization",
            release_id=rel_id,
            binding_digest=compute_candidate_binding_digest(bnd),
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            approval_receipt_id=appr_rcpt_id,
            qa_report_digest=qa_dig,
            qa_receipt_execution_id=_QA_EXEC,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            expected_lifecycle_revision=approved.revision,
            expected_portfolio_revision=bnd.expected_portfolio_revision,
            deployment_target=_TARGET,
            deployment_identifier=dep_id,
            event_digest=compute_event_payload_digest(ev_dep),
            policy_version=_POLICY_VER,
            native_preparation_digest=np_dig,
        )
    )
    dep_env = auth.issue_receipt(
        receipt_id=f"rcpt_d_{rel_id.removeprefix('rel_')}",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rel_id,
        payload_digest=dep_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=2),
    )
    dep_res = execute_native_atomic_deployment(
        persistence=persistence,
        transport=git_tr,
        target_config=cfg,
        release_id=rel_id,
        approval_id=appr.approval_id,
        approval_receipt_id=appr_rcpt_id,
        qa_receipt_execution_id=_QA_EXEC,
        policy_version=_POLICY_VER,
        deployment_identifier=dep_id,
        artifact_bytes=arts,
        deploy_event_id=f"{rel_id}_e4",
        verify_event_id=f"{rel_id}_e5",
        actor="job_9",
        deploy_authorization_envelope=dep_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prepared_commit=prep,
        for_production=False,
    )
    if publish:
        http_tr = _ModeHttpTransport(
            {
                f"{_ORIGIN}/": HttpResponse(
                    status_code=200,
                    body=b"<html>ok</html>",
                    headers={
                        "x-careeros-deployment-id": dep_id,
                        "x-careeros-commit-sha": dep_res.target_commit_sha,
                    },
                    final_url=f"{_ORIGIN}/",
                ),
                f"{_ORIGIN}/data/content.json": HttpResponse(
                    status_code=200, body=_CNT_BYTES, final_url=f"{_ORIGIN}/data/content.json"
                ),
                f"{_ORIGIN}/cv/resume.pdf": HttpResponse(
                    status_code=200, body=cv_bytes, final_url=f"{_ORIGIN}/cv/resume.pdf"
                ),
            }
        )
        http_out = verify_deployed_artifacts_http(
            transport=http_tr,
            target=HttpVerificationTarget(
                portfolio_origin=_ORIGIN,
                allowed_hosts=frozenset({_HOST}),
                designated_cv_path=_CV_PATH,
                designated_content_path=_CNT_PATH,
                max_attempts=1,
            ),
            expected_binding=bnd,
            expected_deployment_target=_TARGET,
            expected_deployment_identifier=dep_id,
            expected_commit_sha=dep_res.target_commit_sha,
            verifier_id=_VERIFIER_ID,
            evaluation_time=_T0,
            for_production=False,
        )
        assert http_out.verified and http_out.evidence is not None
        ev: DeploymentVerificationEvidence = http_out.evidence
        vr_env = auth.issue_receipt(
            receipt_id=f"rcpt_v_{rel_id.removeprefix('rel_')}",
            purpose="deployment_verification",
            issuer_id=_ISSUER,
            key_id="k1",
            release_id=rel_id,
            payload_digest=compute_deployment_verification_digest(ev),
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(hours=2),
        )
        publish_verified_release(
            persistence,
            release_id=rel_id,
            event_id=f"{rel_id}_e6",
            actor="job_10",
            reason="Authenticated synthetic publish fixture",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    return man, dep_res.target_commit_sha


def _execute_rollback_and_recovery_fixture(
    *,
    persistence: AuthenticatedReleasePersistence,
    git_tr: MockGitHubNativeTransport,
    auth: HmacReceiptAuthority,
    prior_rel_id: str,
    prior_dep_id: str,
    prior_man: ReleaseManifestV2,
    prior_commit: str,
    failing_rel_id: str,
    failing_commit: str,
) -> None:
    v1_arts = {_CV_PATH: _CV_V1, _CNT_PATH: _CNT_BYTES}
    prep_rb = git_tr.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=failing_commit,
        files=v1_arts,
        commit_message=f"rollback({failing_rel_id}): restore {prior_rel_id}",
        plan_digest=f"sha256:{'7' * 64}",
    )
    snap = persistence.load_snapshot()
    v1_lc = snap.lifecycles[prior_rel_id]
    v2_lc = snap.lifecycles[failing_rel_id]
    assert prior_man.manifest_digest is not None
    rbb = RollbackAuthorizationBinding(
        failing_release_id=failing_rel_id,
        prior_release_id=prior_rel_id,
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=prior_man.manifest_digest,
        original_prior_commit_sha=prior_commit,
        incident_reference="INC-MODE-001",
        repository=_REPO,
        branch=_BRANCH,
        qualified_ref=f"refs/heads/{_BRANCH}",
        expected_base_head_sha=failing_commit,
        prepared_rollback_commit_sha=prep_rb.prepared_commit_sha,
        prepared_rollback_tree_sha=prep_rb.prepared_tree_sha,
        restored_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        deleted_managed_paths=(),
        failing_lifecycle_revision=v2_lc.revision,
        store_revision=snap.revision,
    )
    rb_env = auth.issue_receipt(
        receipt_id=f"rcpt_rb_{failing_rel_id.removeprefix('rel_')}",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=failing_rel_id,
        payload_digest=compute_rollback_authorization_digest(rbb),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=2),
    )
    rb_res = execute_forward_rollback(
        persistence=persistence,
        transport=git_tr,
        target_config=DeploymentTargetConfig(
            repository=_REPO,
            branch=_BRANCH,
            deployment_target=_TARGET,
            allowed_content_paths=frozenset({_CV_PATH, _CNT_PATH}),
            max_retries=1,
        ),
        failing_release_id=failing_rel_id,
        incident_reference="INC-MODE-001",
        rollback_event_id=f"{failing_rel_id}_rb1",
        actor="job_11",
        prior_artifact_bytes=v1_arts,
        prior_content_auth=_ModePriorAuth(),
        prepared_rollback=prep_rb,
        rollback_authorization_envelope=rb_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    snap_rb = persistence.load_snapshot()
    v2_rb = snap_rb.lifecycles[failing_rel_id]
    rec_ev = RecoveryVerificationEvidence(
        failing_release_id=failing_rel_id,
        prior_release_id=prior_rel_id,
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=prior_man.manifest_digest,
        incident_reference="INC-MODE-001",
        deployment_target=_TARGET,
        target_commit_sha=prior_commit,
        deployment_identifier=prior_dep_id,
        observed_content_digest=_CNT_CANON,
        observed_cv_sha256=f"sha256:{hashlib.sha256(_CV_V1).hexdigest()}",
        observed_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_VERIFIER_ID,
        forward_rollback_commit_sha=rb_res.rollback_commit_sha,
        forward_rollback_tree_sha=rb_res.rollback_tree_sha,
    )
    rec_event = ReleaseTransitionEvent(
        event_id=f"{failing_rel_id}_restored",
        release_id=failing_rel_id,
        expected_revision=v2_rb.revision,
        from_state=ReleaseState.ROLLING_BACK,
        to_state=ReleaseState.RESTORED,
        occurred_at=_T0,
        actor="job_11",
        reason="Authenticated synthetic recovery verified",
    )
    rec_payload = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id=failing_rel_id,
            prior_release_id=prior_rel_id,
            prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
            prior_manifest_digest=prior_man.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=compute_event_payload_digest(rec_event),
            expected_lifecycle_revision=v2_rb.revision,
            incident_reference="INC-MODE-001",
            deployment_target=_TARGET,
            deployment_identifier=prior_dep_id,
            target_commit_sha=prior_commit,
            forward_rollback_commit_sha=rb_res.rollback_commit_sha,
            forward_rollback_tree_sha=rb_res.rollback_tree_sha,
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id=f"rcpt_rec_{failing_rel_id.removeprefix('rel_')}",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=failing_rel_id,
        payload_digest=rec_payload,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=2),
    )
    finalize_rollback_recovery(
        persistence=persistence,
        failing_release_id=failing_rel_id,
        event_id=f"{failing_rel_id}_restored",
        operator="job_11",
        incident_reference="INC-MODE-001",
        reason="Authenticated synthetic recovery verified",
        recovery_verification_evidence=rec_ev,
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_VERIFIER_ID),
        recovery_receipt_envelope=rec_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prior_content_auth=_ModePriorAuth(),
        rollback_commit_sha=rb_res.rollback_commit_sha,
        rollback_tree_sha=rb_res.rollback_tree_sha,
        allow_synthetic=True,
        for_production=False,
    )


def test_group_a_b_c_first_not_due_due_preview_and_partial_execution() -> None:
    storage = InMemoryVaultStorage()

    blk_uninit = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_uninit",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(_BASE_SHA),
        allow_initialize_vault=False,
    )
    assert blk_uninit.status == "blocked"
    assert blk_uninit.reason_code == "vault_uninitialized"

    with pytest.raises(ReleaseError) as exc_prod:
        execute_coordinated_pipeline(
            request=PipelineRequest(
                run_id="run_int_prod",
                mode=PipelineMode.RECONCILE_ONLY,
                trigger=TriggerType.SCHEDULE,
                now=_T0,
                for_production=True,
            ),
            vault_storage=storage,
        )
    assert exc_prod.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    first = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_first",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(_BASE_SHA),
        allow_initialize_vault=True,
    )
    assert first.status == "completed"
    assert first.reconciliation_complete is True
    assert first.checkpoint_advanced is True
    assert first.summary["collection_executed"] is True

    not_due = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_notdue",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0 + timedelta(hours=1),
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(_BASE_SHA),
    )
    assert not_due.action == PipelineAction.NOT_DUE
    assert not_due.status == "skipped"
    assert not_due.expensive_processing_executed is False
    assert not_due.checkpoint_advanced is False

    preview = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_preview",
            mode=PipelineMode.PREVIEW,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0 + timedelta(hours=2),
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(_BASE_SHA),
    )
    assert preview.status == "completed"
    assert preview.checkpoint_advanced is False
    bundle_after_prev, _ = storage.load_bundle()
    assert bundle_after_prev.checkpoint.last_successful_full_reconciliation == _T0

    partial = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_partial",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0 + timedelta(hours=240),
            for_production=False,
        ),
        vault_storage=storage,
        collector=_failing_collector(),
    )
    assert partial.status == "failed"
    assert partial.action == PipelineAction.CONTINUATION_REQUIRED
    assert partial.reconciliation_complete is False
    assert partial.checkpoint_advanced is False
    assert partial.summary["pending_continuation"] is True
    assert partial.summary["complete_inventory"] is False
    bundle_after_part, _ = storage.load_bundle()
    assert bundle_after_part.continuation is not None
    assert bundle_after_part.checkpoint.last_successful_full_reconciliation == _T0

    no_col = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_nocol",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0 + timedelta(hours=241),
            for_production=False,
        ),
        vault_storage=storage,
        collector=None,
    )
    assert no_col.status == "blocked"
    assert no_col.reason_code == "collector_required_for_reconciliation"


def test_approve_mode_requires_persisted_approved_outcome() -> None:
    storage = InMemoryVaultStorage(VaultStateBundle.empty(now=_T0, run_id="run_init_appr"))
    auth = _make_auth()

    ap_no = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_ap_none",
            mode=PipelineMode.APPROVE,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
    )
    assert ap_no.status == "blocked"

    # Empty release snapshot with no pending release covers pending_release_id is None branch
    empty_rel_store = InMemoryReleaseStorage(
        build_release_store_snapshot(revision=0, updated_at=_T0)
    )
    empty_rel_p = AuthenticatedReleasePersistence(
        empty_rel_store, receipt_authority=auth, expected_issuer_id=_ISSUER, allow_synthetic=True
    )
    ap_empty = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_ap_empty",
            mode=PipelineMode.APPROVE,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=empty_rel_p,
    )
    assert ap_empty.status == "blocked"

    p_await, _, appr, qa_dig = _make_awaiting_approval_release(
        rel_id="rel_appr_001", parent_sha=_BASE_SHA, cv_bytes=_CV_V1, auth=auth
    )

    ap_no_handler = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_ap_nohandler",
            mode=PipelineMode.APPROVE,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_await,
    )
    assert ap_no_handler.status == "blocked"
    assert ap_no_handler.reason_code == "approval_authorization_required"

    # Misleading True no-op handler must fail closed (FIX-003)
    ap_noop = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_ap_noop",
            mode=PipelineMode.APPROVE,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_await,
        approve_handler=lambda _rid: True,
    )
    assert ap_noop.status == "blocked"
    assert ap_noop.reason_code == "approval_not_persisted"
    assert p_await.load_snapshot().lifecycles["rel_appr_001"].state == (
        ReleaseState.AWAITING_APPROVAL
    )

    # Genuine authenticated approval persists APPROVED
    def _do_approve(rid: str) -> bool:
        _approve_persisted_release(
            persistence=p_await, rel_id=rid, appr=appr, qa_dig=qa_dig, auth=auth
        )
        return True

    ap_ok = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_ap_ok",
            mode=PipelineMode.APPROVE,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_await,
        approve_handler=_do_approve,
    )
    assert ap_ok.status == "completed"
    assert ap_ok.reason_code == "candidate_approved"
    assert p_await.load_snapshot().lifecycles["rel_appr_001"].state == ReleaseState.APPROVED


def test_preview_mode_preserves_nonterminal_pending_release() -> None:
    storage = InMemoryVaultStorage(VaultStateBundle.empty(now=_T0, run_id="run_init_prev"))
    auth = _make_auth()
    p_await, _, _, _ = _make_awaiting_approval_release(
        rel_id="rel_prev_hold", parent_sha=_BASE_SHA, cv_bytes=_CV_V1, auth=auth
    )
    prev_pres = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_prev_hold",
            mode=PipelineMode.PREVIEW,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_await,
    )
    assert prev_pres.status == "blocked"
    assert prev_pres.action == PipelineAction.AWAITING_APPROVAL
    assert prev_pres.reason_code == "nonterminal_pending_release_preserved"


def test_publish_mode_requires_persisted_published_outcome() -> None:
    storage = InMemoryVaultStorage(VaultStateBundle.empty(now=_T0, run_id="run_init_pub"))
    auth = _make_auth()
    git_tr = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>base</html>"},
    )
    p_pub, _, appr, qa_dig = _make_awaiting_approval_release(
        rel_id="rel_pub_001", parent_sha=_BASE_SHA, cv_bytes=_CV_V1, auth=auth
    )

    pub_unapproved = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_pub_unappr",
            mode=PipelineMode.PUBLISH,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_pub,
    )
    assert pub_unapproved.status == "blocked"
    assert pub_unapproved.reason_code == "candidate_not_approved_for_publish"

    appr_rcpt_id = _approve_persisted_release(
        persistence=p_pub, rel_id="rel_pub_001", appr=appr, qa_dig=qa_dig, auth=auth
    )

    pub_no_handler = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_pub_nohandler",
            mode=PipelineMode.PUBLISH,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_pub,
    )
    assert pub_no_handler.status == "blocked"
    assert pub_no_handler.reason_code == "publish_verification_or_auth_failed"

    # Misleading True no-op handler must fail closed (FIX-003)
    pub_noop = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_pub_noop",
            mode=PipelineMode.PUBLISH,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_pub,
        publish_handler=lambda _rid: True,
    )
    assert pub_noop.status == "blocked"
    assert pub_noop.reason_code == "publish_not_persisted_or_unverified"
    assert p_pub.load_snapshot().last_verified_release_id is None

    def _do_publish(rid: str) -> bool:
        _deploy_and_optionally_publish_fixture(
            persistence=p_pub,
            git_tr=git_tr,
            auth=auth,
            rel_id=rid,
            dep_id="dep_pub_001",
            appr_id=appr.approval_id,
            appr_rcpt_id=appr_rcpt_id,
            qa_dig=qa_dig,
            cv_bytes=_CV_V1,
            publish=True,
        )
        return True

    pub_ok = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_pub_ok",
            mode=PipelineMode.PUBLISH,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_pub,
        publish_handler=_do_publish,
    )
    assert pub_ok.status == "completed"
    assert pub_ok.reason_code == "synthetic_publish_completed"
    assert pub_ok.last_verified_release_id == "rel_pub_001"
    snap = p_pub.load_snapshot()
    assert snap.lifecycles["rel_pub_001"].state == ReleaseState.PUBLISHED
    assert (
        snap.lifecycles["rel_pub_001"].deployment_record.deployment_verification_evidence
        is not None
    )


def test_recovery_blocks_non_rollback_and_rollback_requires_persisted_restored() -> None:
    storage = InMemoryVaultStorage(VaultStateBundle.empty(now=_T0, run_id="run_init_rb"))
    auth = _make_auth()
    git_tr = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>base</html>"},
    )
    # Build real published prior release rel_rb_v1
    p_rb, _, appr_v1, qa_v1 = _make_awaiting_approval_release(
        rel_id="rel_rb_v1", parent_sha=_BASE_SHA, cv_bytes=_CV_V1, auth=auth
    )
    # Before any verified prior release exists, ROLLBACK is blocked
    rb_no_prior = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_rb_noprior",
            mode=PipelineMode.ROLLBACK,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_rb,
    )
    assert rb_no_prior.status == "blocked"
    assert rb_no_prior.reason_code == "no_verified_prior_release_for_rollback"

    appr_rcpt_v1 = _approve_persisted_release(
        persistence=p_rb, rel_id="rel_rb_v1", appr=appr_v1, qa_dig=qa_v1, auth=auth
    )
    v1_man, v1_commit = _deploy_and_optionally_publish_fixture(
        persistence=p_rb,
        git_tr=git_tr,
        auth=auth,
        rel_id="rel_rb_v1",
        dep_id="dep_rb_v1",
        appr_id=appr_v1.approval_id,
        appr_rcpt_id=appr_rcpt_v1,
        qa_dig=qa_v1,
        cv_bytes=_CV_V1,
        publish=True,
    )
    # Deploy failing rel_rb_v2 (stops in VERIFYING, not PUBLISHED)
    _, _, appr_v2, qa_v2 = _make_awaiting_approval_release(
        rel_id="rel_rb_v2",
        parent_sha=v1_commit,
        cv_bytes=_CV_V2,
        auth=auth,
        existing=p_rb,
    )
    appr_rcpt_v2 = _approve_persisted_release(
        persistence=p_rb, rel_id="rel_rb_v2", appr=appr_v2, qa_dig=qa_v2, auth=auth
    )
    _, v2_commit = _deploy_and_optionally_publish_fixture(
        persistence=p_rb,
        git_tr=git_tr,
        auth=auth,
        rel_id="rel_rb_v2",
        dep_id="dep_rb_v2",
        appr_id=appr_v2.approval_id,
        appr_rcpt_id=appr_rcpt_v2,
        qa_dig=qa_v2,
        cv_bytes=_CV_V2,
        publish=False,
    )

    # Mark recovery_required via real snapshot commit preserving last_verified_release_id=rel_rb_v1
    snap_pre = p_rb.load_snapshot()
    p_rb.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap_pre.revision + 1,
            updated_at=_T0,
            pending_release_id="rel_rb_v2",
            last_verified_release_id="rel_rb_v1",
            recovery_required=True,
            recovery_reason="Synthetic HTTP verification failure",
            manifests=dict(snap_pre.manifests),
            lifecycles=dict(snap_pre.lifecycles),
            approvals=dict(snap_pre.approvals),
            receipts=dict(snap_pre.receipts),
        ),
        expected_store_revision=snap_pre.revision,
        evaluation_time=_T0,
        for_production=False,
    )

    # Recovery blocks non-rollback modes
    rec_blk = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_rb_block_prev",
            mode=PipelineMode.PREVIEW,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_rb,
    )
    assert rec_blk.status == "blocked"
    assert rec_blk.reason_code == "recovery_blocks_non_rollback_execution"

    # Missing handler blocked
    rb_no_handler = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_rb_nohandler",
            mode=PipelineMode.ROLLBACK,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_rb,
    )
    assert rb_no_handler.status == "blocked"
    assert rb_no_handler.reason_code == "rollback_authorization_or_recovery_failed"

    # Misleading True no-op handler must fail closed (FIX-003)
    rb_noop = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_rb_noop",
            mode=PipelineMode.ROLLBACK,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_rb,
        rollback_handler=lambda _rid: True,
    )
    assert rb_noop.status == "blocked"
    assert rb_noop.reason_code == "rollback_not_persisted_or_unverified"

    def _do_rollback(prior_id: str) -> bool:
        assert prior_id == "rel_rb_v1"
        _execute_rollback_and_recovery_fixture(
            persistence=p_rb,
            git_tr=git_tr,
            auth=auth,
            prior_rel_id=prior_id,
            prior_dep_id="dep_rb_v1",
            prior_man=v1_man,
            prior_commit=v1_commit,
            failing_rel_id="rel_rb_v2",
            failing_commit=v2_commit,
        )
        return True

    rb_ok = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_rb_ok",
            mode=PipelineMode.ROLLBACK,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_rb,
        rollback_handler=_do_rollback,
    )
    assert rb_ok.status == "completed"
    assert rb_ok.reason_code == "synthetic_rollback_restored"
    assert rb_ok.last_verified_release_id == "rel_rb_v1"
    final_snap = p_rb.load_snapshot()
    assert final_snap.lifecycles["rel_rb_v2"].state == ReleaseState.RESTORED
    assert final_snap.recovery_required is False


def test_integrated_pipeline_candidate_generation_failure_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import careeros.automation.pipeline as pipe_mod

    def _empty_portfolio(*_args: object, **_kwargs: object) -> PortfolioCompositionResult:
        return PortfolioCompositionResult(status="blocked", content=None, blockers=["forced_fail"])

    monkeypatch.setattr(pipe_mod, "compose_public_portfolio_content", _empty_portfolio)
    report = run_integrated_synthetic_pipeline(
        run_id="run_int_cand_fail",
        now=_T0,
        render_cv_artifacts=False,
    )
    assert report.status == "failed"
    assert report.action == PipelineAction.FAILED
    assert report.reason_code == "candidate_generation_failed"
    assert report.summary["candidate_generated"] is False
    assert report.summary["cv_rendered"] is False
    assert report.summary["core_qa_executed"] is False


def test_integrated_pipeline_render_artifacts_explicit_and_temp_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Real hosted CI Typst/LibreOffice rendering with explicit work_dir
    rep_dir = run_integrated_synthetic_pipeline(
        run_id="run_int_rnd_dir",
        now=_T0,
        work_dir=tmp_path / "render_work",
        render_cv_artifacts=True,
    )
    assert rep_dir.status == "completed"
    assert rep_dir.summary["cv_rendered"] is True
    assert rep_dir.summary["core_qa_release_ready"] is False
    assert rep_dir.summary["browser_qa_status"] == "not_run"

    # Real hosted CI Typst/LibreOffice rendering with TemporaryDirectory (work_dir=None)
    rep_tmp = run_integrated_synthetic_pipeline(
        run_id="run_int_rnd_tmp",
        now=_T0,
        work_dir=None,
        render_cv_artifacts=True,
    )
    assert rep_tmp.status == "completed"
    assert rep_tmp.summary["cv_rendered"] is True

    # Deterministic mocked render-blocked branch
    import careeros.automation.pipeline as pipe_mod

    def _blocked_render(*_args: object, **_kwargs: object) -> CVRenderResult:
        return CVRenderResult(
            status="blocked",
            audience=CVAudience.PUBLIC,
            destination=PublicationDestination.PUBLIC_CV,
            template_id="default",
            template_version="1.0.0",
            template_digest=f"sha256:{'0' * 64}",
            blockers=["forced_render_block"],
            rendered_at=_T0,
        )

    monkeypatch.setattr(pipe_mod, "render_cv_documents", _blocked_render)
    rep_blk = run_integrated_synthetic_pipeline(
        run_id="run_int_rnd_blk",
        now=_T0,
        work_dir=tmp_path / "render_blk",
        render_cv_artifacts=True,
    )
    assert rep_blk.status == "completed"
    assert rep_blk.summary["cv_rendered"] is False


def test_group_d_e_g_h_k_integrated_synthetic_pipeline_and_cli(tmp_path: Path) -> None:
    report = run_integrated_synthetic_pipeline(
        run_id="run_cp7_int_test_001",
        now=_T0,
        work_dir=tmp_path / "int_work",
        render_cv_artifacts=False,
    )
    assert report.status == "completed"
    assert report.evidence_classification == "synthetic"
    assert report.production_publishing_enabled is False
    assert report.reconciliation_complete is True
    assert report.checkpoint_advanced is True

    s = report.summary
    assert s["collection_executed"] is True
    assert s["reconciliation_complete"] is True
    assert s["checkpoint_advanced"] is True
    assert s["candidate_generated"] is True
    assert s["cv_rendered"] is False
    assert s["core_qa_executed"] is True
    assert s["core_qa_release_ready"] is False
    assert s["browser_qa_executed"] is False
    assert s["browser_qa_status"] == "not_run"
    assert s["approved_candidate_verified"] is True
    assert s["synthetic_publication_completed"] is True
    assert s["synthetic_rollback_verified"] is True
    assert s["prior_verified_release_restored"] is True
    assert s["distinct_forward_commit"] is True
    assert s["v2_http_verification_failed"] is True
    assert s["restored_state"] == "RESTORED"
    assert s["vault_repositories_materialized"] == 1
    assert s["live_production_modified"] is False
    assert s["cp7_status"] == "pending_hosted_verification"

    reloaded, _ = FileVaultStorage(tmp_path / "int_work" / "vault").load_bundle()
    assert len(reloaded.knowledge.repositories) == 1
    assert reloaded.checkpoint.last_successful_full_reconciliation == _T0

    out = StringIO()
    code = cli_main(
        ["automation", "integrated-demo", "--run-id", "run_cli_int_001"],
        stdout=out,
    )
    assert code == 0
    data = json.loads(out.getvalue())
    assert data["status"] == "completed"
    assert data["run_id"] == "run_cli_int_001"
    assert data["summary"]["prior_verified_release_restored"] is True

    out_bad = StringIO()
    assert (
        cli_main(
            ["automation", "integrated-demo", "--run-id", "invalid_id"],
            stdout=out_bad,
        )
        == 2
    )
